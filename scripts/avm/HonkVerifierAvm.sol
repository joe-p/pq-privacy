// ---------------------------------------------------------------------------
// AVM staged UltraHonk verifier.
//
// `scripts/avm_honk_verifier.py` appends this file to the libraries and
// verification key of a Barretenberg-generated `Verifier.sol`, replacing its
// `BaseZKHonkVerifier`/`HonkVerifier` contracts. Everything above this point
// (FrLib, Honk, ZKTranscriptLib, RelationsLib, CommitmentSchemeLib, the EC
// helpers and HonkVerificationKey) is Barretenberg's code, unchanged.
//
// The verification math is Barretenberg's `BaseZKHonkVerifier.verify`, adapted
// to three AVM constraints:
//
// 1. Values are capped at 4 KiB, so the proof (7-9 KiB) arrives as three
//    calldata chunks and every intermediate lives in contract storage (boxes).
// 2. Programs are capped at 16 KiB, so the stages are linked libraries
//    (`--link-library`), one app each, that run against this contract's
//    storage through a `storage` reference instead of passing proofs through
//    ABI args/logs.
// 3. A group has roughly 180k opcodes even with op-ups, so verification is a
//    sequence of app calls, one stage each. Every field inversion is batched
//    with Montgomery's trick: one modexp (~17k opcodes) per stage instead of
//    one per inverted value (~400 in the EVM verifier).
//
// Stages, in order (each is one app call, see `HonkVerifier`):
//
//   verifyLoad(proof0, proof1, proof2)        parse and store the proof
//   verifyTranscript(publicInputs)            Fiat-Shamir transcript, PI delta
//   verifySumcheckRounds(maxRounds)           PI delta, sumcheck rounds; resumable
//   verifySumcheckRelations()                 relation accumulation + final check
//   verifyShpleminiPrepare()                  Shplemini MSM scalars
//   verifyConsistency(maxTerms)               small-subgroup IPA check; resumable
//   verifyMsm(maxPoints)                      batch MSM, resumable
//   verifyFinalize()                          pairing check
//
// Resumable stages are called until `stage()` advances.
//
// A failing check reverts its stage. `verified()` is true only once
// `verifyFinalize` succeeded for the proof loaded by the latest `verifyLoad`.
// ---------------------------------------------------------------------------

uint256 constant AVM_NUM_WITNESS_ENTITIES = 8 + NUM_MASKING_POLYNOMIALS;
uint256 constant AVM_NUM_ELEMENTS_COMM = 2;
uint256 constant AVM_NUM_ELEMENTS_FR = 1;
uint256 constant AVM_NUM_LIBRA_EVALUATIONS = 4;
uint256 constant AVM_LIBRA_COMMITMENTS = 3;
uint256 constant AVM_LIBRA_UNIVARIATES_LENGTH = 9;
uint256 constant AVM_SHIFTED_COMMITMENTS_START = 30;
uint256 constant AVM_PERMUTATION_ARGUMENT_VALUE_SEPARATOR = 1 << 28;
uint256 constant AVM_MSM_SIZE = NUMBER_UNSHIFTED_ZK + LOG_N + AVM_LIBRA_COMMITMENTS + 2;
uint256 constant AVM_NUM_USER_PUBLIC_INPUTS = NUMBER_OF_PUBLIC_INPUTS - PAIRING_POINTS_SIZE;

uint256 constant AVM_STAGE_EMPTY = 0;
uint256 constant AVM_STAGE_PROOF = 1;
uint256 constant AVM_STAGE_LOADED = 2;
uint256 constant AVM_STAGE_SUMCHECK_ROUNDS = 3;
uint256 constant AVM_STAGE_SUMCHECK = 4;
uint256 constant AVM_STAGE_SHPLEMINI = 5;
uint256 constant AVM_STAGE_CONSISTENCY = 6;
uint256 constant AVM_STAGE_MSM = 7;
uint256 constant AVM_STAGE_VERIFIED = 8;

struct AvmVerifierState {
    uint256 stage;
    Honk.ZKProof proof;
    bytes32[AVM_NUM_USER_PUBLIC_INPUTS] publicInputs;
    ZKTranscript tp;
    // Sumcheck
    uint256 sumcheckRound;
    Fr roundTargetSum;
    Fr powPartialEvaluation;
    // Shplemini MSM scalars (the commitments are read from the proof and VK)
    Fr[AVM_MSM_SIZE] scalars;
    // Small-subgroup IPA consistency check
    uint256 consistencyCursor;
    Fr consistencyEval;
    Fr consistencyRootPower;
    Fr consistencyFirstInverse;
    // Batch MSM
    uint256 msmCursor;
    Honk.G1Point msmAcc;
}

/// puya-sol emits a linked library's storage runtime only when the library
/// visibly touches storage slots; a library whose only storage access is
/// through a `storage` reference parameter would otherwise lack it. Naming
/// the reference's slot in assembly marks the calling function as such.
function _bindStorage(AvmVerifierState storage s) pure {
    assembly {
        pop(s.slot)
    }
}

library AvmFr {
    using FrLib for Fr;

    /// Replace every value with its inverse using one field inversion.
    /// Reverts (FrLib.invert's InvertOfZero) if any value is zero, exactly
    /// where the per-value inversions it replaces would have reverted.
    function batchInvert(Fr[] memory values) internal view {
        uint256 n = values.length;
        Fr[] memory prefix = new Fr[](n);
        Fr acc = ONE;
        for (uint256 i = 0; i < n; ++i) {
            prefix[i] = acc;
            acc = acc * values[i];
        }
        Fr inv = acc.invert();
        for (uint256 i = n; i > 0; --i) {
            uint256 k = i - 1;
            Fr v = values[k];
            values[k] = inv * prefix[k];
            inv = inv * v;
        }
    }
}

/// Reads the proof from three calldata chunks (each one AVM value). Chunk
/// boundaries must fall on 32-byte words.
library AvmProofReader {
    function word(bytes calldata a, bytes calldata b, bytes calldata c, uint256 off)
        internal
        pure
        returns (uint256)
    {
        if (off < a.length) {
            return uint256(bytes32(a[off:off + FIELD_ELEMENT_SIZE]));
        }
        off -= a.length;
        if (off < b.length) {
            return uint256(bytes32(b[off:off + FIELD_ELEMENT_SIZE]));
        }
        off -= b.length;
        return uint256(bytes32(c[off:off + FIELD_ELEMENT_SIZE]));
    }

    function fr(bytes calldata a, bytes calldata b, bytes calldata c, uint256 off) internal pure returns (Fr) {
        return FrLib.from(word(a, b, c, off));
    }

    function g1(bytes calldata a, bytes calldata b, bytes calldata c, uint256 off)
        internal
        pure
        returns (Honk.G1Point memory point)
    {
        uint256 x = word(a, b, c, off);
        uint256 y = word(a, b, c, off + FIELD_ELEMENT_SIZE);
        require(x < Q && y < Q, Errors.ValueGeGroupOrder());
        point = Honk.G1Point({x: x, y: y});
    }

    /// Barretenberg's ZKTranscriptLib.loadProof, reading from three chunks.
    function loadProof(bytes calldata a, bytes calldata b, bytes calldata c)
        internal
        pure
        returns (Honk.ZKProof memory p)
    {
        uint256 boundary = 0x0;

        for (uint256 i = 0; i < PAIRING_POINTS_SIZE; i++) {
            uint256 limb = word(a, b, c, boundary);
            require(limb < 2 ** (i % 2 == 0 ? 136 : 120), Errors.ValueGeLimbMax());
            p.pairingPointObject[i] = FrLib.from(limb);
            boundary += FIELD_ELEMENT_SIZE;
        }

        p.geminiMaskingPoly = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;

        p.w1 = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.w2 = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.w3 = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;

        p.lookupReadCounts = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.lookupReadTags = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.w4 = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.lookupInverses = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.zPerm = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.libraCommitments[0] = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;

        p.libraSum = fr(a, b, c, boundary);
        boundary += FIELD_ELEMENT_SIZE;
        for (uint256 i = 0; i < LOG_N; i++) {
            for (uint256 j = 0; j < ZK_BATCHED_RELATION_PARTIAL_LENGTH; j++) {
                p.sumcheckUnivariates[i][j] = fr(a, b, c, boundary);
                boundary += FIELD_ELEMENT_SIZE;
            }
        }

        for (uint256 i = 0; i < NUMBER_OF_ENTITIES_ZK; i++) {
            p.sumcheckEvaluations[i] = fr(a, b, c, boundary);
            boundary += FIELD_ELEMENT_SIZE;
        }

        p.libraEvaluation = fr(a, b, c, boundary);
        boundary += FIELD_ELEMENT_SIZE;

        p.libraCommitments[1] = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.libraCommitments[2] = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;

        for (uint256 i = 0; i < LOG_N - 1; i++) {
            p.geminiFoldComms[i] = g1(a, b, c, boundary);
            boundary += GROUP_ELEMENT_SIZE;
        }

        for (uint256 i = 0; i < LOG_N; i++) {
            p.geminiAEvaluations[i] = fr(a, b, c, boundary);
            boundary += FIELD_ELEMENT_SIZE;
        }

        for (uint256 i = 0; i < 4; i++) {
            p.libraPolyEvals[i] = fr(a, b, c, boundary);
            boundary += FIELD_ELEMENT_SIZE;
        }

        p.shplonkQ = g1(a, b, c, boundary);
        boundary += GROUP_ELEMENT_SIZE;
        p.kzgQuotient = g1(a, b, c, boundary);
    }

    function calculateProofSize(uint256 logN) internal pure returns (uint256) {
        uint256 proofLength = AVM_NUM_WITNESS_ENTITIES * AVM_NUM_ELEMENTS_COMM;
        proofLength += AVM_NUM_ELEMENTS_COMM * 3;
        proofLength += logN * ZK_BATCHED_RELATION_PARTIAL_LENGTH * AVM_NUM_ELEMENTS_FR;
        proofLength += NUMBER_OF_ENTITIES_ZK * AVM_NUM_ELEMENTS_FR;
        proofLength += AVM_NUM_ELEMENTS_FR * 2;
        proofLength += logN * AVM_NUM_ELEMENTS_FR;
        proofLength += AVM_NUM_LIBRA_EVALUATIONS * AVM_NUM_ELEMENTS_FR;
        proofLength += (logN - 1) * AVM_NUM_ELEMENTS_COMM;
        proofLength += AVM_NUM_ELEMENTS_COMM * 2;
        proofLength += PAIRING_POINTS_SIZE;
        return proofLength * 32;
    }
}

/// Stages 1 and 2: parse and store the proof, then derive and store the
/// Fiat-Shamir transcript and the public input delta.
library AvmLoadLib {
    using FrLib for Fr;

    function load(AvmVerifierState storage s, bytes calldata proof0, bytes calldata proof1, bytes calldata proof2)
        external
    {
        _bindStorage(s);
        uint256 expectedProofSize = AvmProofReader.calculateProofSize(LOG_N);
        uint256 proofSize = proof0.length + proof1.length + proof2.length;
        require(
            proof0.length % FIELD_ELEMENT_SIZE == 0 && proof1.length % FIELD_ELEMENT_SIZE == 0,
            Errors.ProofLengthWrong()
        );
        require(proofSize == expectedProofSize, Errors.ProofLengthWrongWithLogN(LOG_N, proofSize, expectedProofSize));

        s.proof = AvmProofReader.loadProof(proof0, proof1, proof2);
        s.sumcheckRound = 0;
        s.consistencyCursor = 0;
        s.msmCursor = 0;
        s.msmAcc = Honk.G1Point({x: 0, y: 0});
        s.stage = AVM_STAGE_PROOF;
    }

    /// The public input delta is derived in the first sumcheck rounds call,
    /// where its inversion joins that call's batch.
    function transcript(AvmVerifierState storage s, bytes32[] calldata publicInputs) external {
        _bindStorage(s);
        require(s.stage == AVM_STAGE_PROOF, Errors.ProofLengthWrong());
        require(publicInputs.length == AVM_NUM_USER_PUBLIC_INPUTS, Errors.PublicInputsLengthWrong());

        Honk.ZKProof memory p = s.proof;
        s.tp = generateTranscript(p, publicInputs);
        for (uint256 i = 0; i < AVM_NUM_USER_PUBLIC_INPUTS; i++) {
            s.publicInputs[i] = publicInputs[i];
        }
        s.stage = AVM_STAGE_LOADED;
    }

    /// ZKTranscriptLib.generateTranscript. That function is `external`, so
    /// calling it copies the proof struct by value, which on the AVM means one
    /// 12 KiB value; its internal helpers take the proof by reference.
    function generateTranscript(Honk.ZKProof memory proof, bytes32[] calldata publicInputs)
        internal
        pure
        returns (ZKTranscript memory t)
    {
        Fr previousChallenge;
        (t.relationParameters, previousChallenge) = ZKTranscriptLib.generateRelationParametersChallenges(
            proof, publicInputs, VK_HASH, NUMBER_OF_PUBLIC_INPUTS, previousChallenge
        );

        (t.alphas, previousChallenge) = ZKTranscriptLib.generateAlphaChallenges(previousChallenge, proof);

        (t.gateChallenges, previousChallenge) = ZKTranscriptLib.generateGateChallenges(previousChallenge, LOG_N);
        (t.libraChallenge, previousChallenge) = ZKTranscriptLib.generateLibraChallenge(previousChallenge, proof);
        (t.sumCheckUChallenges, previousChallenge) =
            ZKTranscriptLib.generateSumcheckChallenges(proof, previousChallenge, LOG_N);

        (t.rho, previousChallenge) = ZKTranscriptLib.generateRhoChallenge(proof, previousChallenge);

        (t.geminiR, previousChallenge) = ZKTranscriptLib.generateGeminiRChallenge(proof, previousChallenge, LOG_N);

        (t.shplonkNu, previousChallenge) =
            ZKTranscriptLib.generateShplonkNuChallenge(proof, previousChallenge, LOG_N);

        (t.shplonkZ, previousChallenge) = ZKTranscriptLib.generateShplonkZChallenge(proof, previousChallenge);
    }
}

/// Stage 3: the sumcheck round checks (everything in verifySumcheck before
/// the relation accumulation), up to `maxRounds` rounds per call. Each call
/// inverts all of its rounds' barycentric denominators together; the first
/// call also derives the public input delta, its denominator in that batch.
library AvmSumcheckLib {
    using FrLib for Fr;

    /// BaseZKHonkVerifier.computePublicInputDelta, returning the fraction.
    function publicInputDeltaFraction(AvmVerifierState storage s, Fr beta, Fr gamma, uint256 offset)
        internal
        view
        returns (Fr numerator, Fr denominator)
    {
        numerator = Fr.wrap(1);
        denominator = Fr.wrap(1);

        Fr numeratorAcc = gamma + (beta * FrLib.from(AVM_PERMUTATION_ARGUMENT_VALUE_SEPARATOR + offset));
        Fr denominatorAcc = gamma - (beta * FrLib.from(offset + 1));

        for (uint256 i = 0; i < AVM_NUM_USER_PUBLIC_INPUTS; i++) {
            Fr pubInput = FrLib.fromBytes32(s.publicInputs[i]);

            numerator = numerator * (numeratorAcc + pubInput);
            denominator = denominator * (denominatorAcc + pubInput);

            numeratorAcc = numeratorAcc + beta;
            denominatorAcc = denominatorAcc - beta;
        }

        for (uint256 i = 0; i < PAIRING_POINTS_SIZE; i++) {
            Fr pubInput = s.proof.pairingPointObject[i];

            numerator = numerator * (numeratorAcc + pubInput);
            denominator = denominator * (denominatorAcc + pubInput);

            numeratorAcc = numeratorAcc + beta;
            denominatorAcc = denominatorAcc - beta;
        }
    }

    function rounds(AvmVerifierState storage s, uint256 maxRounds) external {
        _bindStorage(s);
        require(s.stage == AVM_STAGE_LOADED, Errors.SumcheckFailed());

        uint256 start = s.sumcheckRound;
        uint256 end = start + maxRounds;
        if (end > LOG_N) {
            end = LOG_N;
        }
        require(end > start, Errors.SumcheckFailed());
        uint256 count = end - start;

        Fr[ZK_BATCHED_RELATION_PARTIAL_LENGTH] memory BARYCENTRIC_LAGRANGE_DENOMINATORS = [
            Fr.wrap(0x0000000000000000000000000000000000000000000000000000000000009d80),
            Fr.wrap(0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51),
            Fr.wrap(0x00000000000000000000000000000000000000000000000000000000000005a0),
            Fr.wrap(0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31),
            Fr.wrap(0x0000000000000000000000000000000000000000000000000000000000000240),
            Fr.wrap(0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593effffd31),
            Fr.wrap(0x00000000000000000000000000000000000000000000000000000000000005a0),
            Fr.wrap(0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593efffec51),
            Fr.wrap(0x0000000000000000000000000000000000000000000000000000000000009d80)
        ];

        // On the first call the last entry is the public input delta's denominator.
        uint256 batchSize = count * ZK_BATCHED_RELATION_PARTIAL_LENGTH + (start == 0 ? 1 : 0);
        Fr[] memory challenges = new Fr[](count);
        Fr[] memory denominatorInverses = new Fr[](batchSize);
        Fr publicInputDeltaNumerator;
        if (start == 0) {
            Fr publicInputDeltaDenominator;
            (publicInputDeltaNumerator, publicInputDeltaDenominator) = publicInputDeltaFraction(
                s,
                s.tp.relationParameters.beta,
                s.tp.relationParameters.gamma,
                5 // pubInputsOffset = NUM_DISABLED_ROWS_IN_SUMCHECK + NUM_ZERO_ROWS = 4 + 1
            );
            denominatorInverses[batchSize - 1] = publicInputDeltaDenominator;
        }
        for (uint256 k = 0; k < count; ++k) {
            Fr roundChallenge = s.tp.sumCheckUChallenges[start + k];
            challenges[k] = roundChallenge;
            for (uint256 i = 0; i < ZK_BATCHED_RELATION_PARTIAL_LENGTH; ++i) {
                denominatorInverses[k * ZK_BATCHED_RELATION_PARTIAL_LENGTH + i] =
                    BARYCENTRIC_LAGRANGE_DENOMINATORS[i] * (roundChallenge - Fr.wrap(i));
            }
        }
        AvmFr.batchInvert(denominatorInverses);

        Fr roundTargetSum;
        Fr powPartialEvaluation;
        if (start == 0) {
            s.tp.relationParameters.publicInputsDelta =
                publicInputDeltaNumerator * denominatorInverses[batchSize - 1];
            roundTargetSum = s.tp.libraChallenge * s.proof.libraSum; // default 0
            powPartialEvaluation = Fr.wrap(1);
        } else {
            roundTargetSum = s.roundTargetSum;
            powPartialEvaluation = s.powPartialEvaluation;
        }

        for (uint256 k = 0; k < count; ++k) {
            uint256 round = start + k;
            Fr[ZK_BATCHED_RELATION_PARTIAL_LENGTH] memory roundUnivariate = s.proof.sumcheckUnivariates[round];
            Fr totalSum = roundUnivariate[0] + roundUnivariate[1];
            require(totalSum == roundTargetSum, Errors.SumcheckFailed());

            Fr roundChallenge = challenges[k];

            // computeNextTargetSum, with the inverses precomputed above
            Fr numeratorValue = Fr.wrap(1);
            Fr targetSum = Fr.wrap(0);
            for (uint256 i = 0; i < ZK_BATCHED_RELATION_PARTIAL_LENGTH; ++i) {
                numeratorValue = numeratorValue * (roundChallenge - Fr.wrap(i));
                targetSum = targetSum
                    + roundUnivariate[i] * denominatorInverses[k * ZK_BATCHED_RELATION_PARTIAL_LENGTH + i];
            }
            roundTargetSum = targetSum * numeratorValue;

            powPartialEvaluation =
                powPartialEvaluation * (Fr.wrap(1) + roundChallenge * (s.tp.gateChallenges[round] - Fr.wrap(1)));
        }

        s.roundTargetSum = roundTargetSum;
        s.powPartialEvaluation = powPartialEvaluation;
        s.sumcheckRound = end;
        if (end == LOG_N) {
            s.stage = AVM_STAGE_SUMCHECK_ROUNDS;
        }
    }
}

/// Stage 4: the relation accumulation and the final sumcheck check (the end
/// of verifySumcheck). RelationsLib is not linked on its own: a storage-less
/// library has a different storage format than this verifier, so it cannot be
/// a delegatecall target. Its code is inlined here instead.
library AvmRelationsLib {
    function relations(AvmVerifierState storage s) external {
        _bindStorage(s);
        require(s.stage == AVM_STAGE_SUMCHECK_ROUNDS, Errors.SumcheckFailed());

        Fr[NUMBER_OF_ENTITIES] memory relationsEvaluations;
        for (uint256 i = 0; i < NUMBER_OF_ENTITIES; i++) {
            relationsEvaluations[i] = s.proof.sumcheckEvaluations[i + NUM_MASKING_POLYNOMIALS];
        }
        Honk.RelationParameters memory rp = s.tp.relationParameters;
        Fr[NUMBER_OF_ALPHAS] memory alphas = s.tp.alphas;
        Fr grandHonkRelationSum =
            RelationsLib.accumulateRelationEvaluations(relationsEvaluations, rp, alphas, s.powPartialEvaluation);

        Fr evaluation = Fr.wrap(1);
        for (uint256 i = 2; i < LOG_N; i++) {
            evaluation = evaluation * (Fr.wrap(1) - s.tp.sumCheckUChallenges[i]);
        }

        grandHonkRelationSum =
            grandHonkRelationSum * (Fr.wrap(1) - evaluation) + s.proof.libraEvaluation * s.tp.libraChallenge;
        require(grandHonkRelationSum == s.roundTargetSum, Errors.SumcheckFailed());
        s.stage = AVM_STAGE_SUMCHECK;
    }
}

/// Stage 5: Shplemini, up to (not including) the batch MSM and the
/// small-subgroup IPA consistency check. Writes the MSM scalars to storage;
/// AvmMsmLib.commitment gives the matching commitments.
library AvmShpleminiLib {
    using FrLib for Fr;

    // Layout of the batch-inverted denominators.
    uint256 internal constant INV_POS0 = 0; // 1/(z - r)
    uint256 internal constant INV_NEG0 = 1; // 1/(z + r)
    uint256 internal constant INV_R = 2; // 1/r
    uint256 internal constant INV_FOLD = 3; // LOG_N: 1/(r^{2^i} (1 - u_i) + u_i)
    uint256 internal constant INV_POS = INV_FOLD + LOG_N; // LOG_N - 1: 1/(z - r^{2^{i+1}})
    uint256 internal constant INV_NEG = INV_POS + LOG_N - 1; // LOG_N - 1: 1/(z + r^{2^{i+1}})
    uint256 internal constant INV_IPA = INV_NEG + LOG_N - 1; // 3: 1/(z - r), 1/(z - g r), 1/(z - 1)
    uint256 internal constant INV_COUNT = INV_IPA + 3;

    function prepare(AvmVerifierState storage s) external {
        _bindStorage(s);
        require(s.stage == AVM_STAGE_SUMCHECK, Errors.ShpleminiFailed());

        CommitmentSchemeLib.ShpleminiIntermediates memory mem;
        Fr geminiR = s.tp.geminiR;
        Fr shplonkZ = s.tp.shplonkZ;
        Fr shplonkNu = s.tp.shplonkNu;
        Fr rho = s.tp.rho;
        Fr[CONST_PROOF_SIZE_LOG_N] memory uChallenges = s.tp.sumCheckUChallenges;
        Fr[CONST_PROOF_SIZE_LOG_N] memory geminiAEvaluations = s.proof.geminiAEvaluations;

        Fr[] memory powers_of_evaluation_challenge = CommitmentSchemeLib.computeSquares(geminiR, LOG_N);

        Fr[] memory inv = new Fr[](INV_COUNT);
        inv[INV_POS0] = shplonkZ - powers_of_evaluation_challenge[0];
        inv[INV_NEG0] = shplonkZ + powers_of_evaluation_challenge[0];
        inv[INV_R] = geminiR;
        for (uint256 i = 0; i < LOG_N; ++i) {
            Fr u = uChallenges[i];
            inv[INV_FOLD + i] = powers_of_evaluation_challenge[i] * (ONE - u) + u;
        }
        for (uint256 i = 0; i < LOG_N - 1; ++i) {
            inv[INV_POS + i] = shplonkZ - powers_of_evaluation_challenge[i + 1];
            inv[INV_NEG + i] = shplonkZ + powers_of_evaluation_challenge[i + 1];
        }
        inv[INV_IPA] = shplonkZ - geminiR;
        inv[INV_IPA + 1] = shplonkZ - SUBGROUP_GENERATOR * geminiR;
        inv[INV_IPA + 2] = shplonkZ - ONE;
        AvmFr.batchInvert(inv);

        Fr[AVM_MSM_SIZE] memory scalars;

        mem.posInvertedDenominator = inv[INV_POS0];
        mem.negInvertedDenominator = inv[INV_NEG0];

        mem.unshiftedScalar = mem.posInvertedDenominator + (shplonkNu * mem.negInvertedDenominator);
        mem.shiftedScalar = inv[INV_R] * (mem.posInvertedDenominator - (shplonkNu * mem.negInvertedDenominator));

        scalars[0] = Fr.wrap(1);

        mem.batchingChallenge = Fr.wrap(1);
        mem.batchedEvaluation = Fr.wrap(0);

        mem.unshiftedScalarNeg = mem.unshiftedScalar.neg();
        mem.shiftedScalarNeg = mem.shiftedScalar.neg();

        for (uint256 i = 1; i <= NUMBER_UNSHIFTED_ZK; ++i) {
            scalars[i] = mem.unshiftedScalarNeg * mem.batchingChallenge;
            mem.batchedEvaluation = mem.batchedEvaluation
                + (s.proof.sumcheckEvaluations[i - NUM_MASKING_POLYNOMIALS] * mem.batchingChallenge);
            mem.batchingChallenge = mem.batchingChallenge * rho;
        }
        for (uint256 i = 0; i < NUMBER_TO_BE_SHIFTED; ++i) {
            uint256 scalarOff = i + AVM_SHIFTED_COMMITMENTS_START;
            uint256 evaluationOff = i + NUMBER_UNSHIFTED_ZK;

            scalars[scalarOff] = scalars[scalarOff] + (mem.shiftedScalarNeg * mem.batchingChallenge);
            mem.batchedEvaluation =
                mem.batchedEvaluation + (s.proof.sumcheckEvaluations[evaluationOff] * mem.batchingChallenge);
            mem.batchingChallenge = mem.batchingChallenge * rho;
        }

        // CommitmentSchemeLib.computeFoldPosEvaluations, with the inverses precomputed above
        Fr[LOG_N] memory foldPosEvaluations;
        {
            Fr batchedEvalAccumulator = mem.batchedEvaluation;
            for (uint256 i = LOG_N; i > 0; --i) {
                Fr challengePower = powers_of_evaluation_challenge[i - 1];
                Fr u = uChallenges[i - 1];

                Fr batchedEvalRoundAcc = ((challengePower * batchedEvalAccumulator * Fr.wrap(2))
                        - geminiAEvaluations[i - 1] * (challengePower * (ONE - u) - u));
                batchedEvalRoundAcc = batchedEvalRoundAcc * inv[INV_FOLD + i - 1];

                batchedEvalAccumulator = batchedEvalRoundAcc;
                foldPosEvaluations[i - 1] = batchedEvalRoundAcc;
            }
        }

        mem.constantTermAccumulator = foldPosEvaluations[0] * mem.posInvertedDenominator;
        mem.constantTermAccumulator =
            mem.constantTermAccumulator + (geminiAEvaluations[0] * shplonkNu * mem.negInvertedDenominator);

        mem.batchingChallenge = shplonkNu.sqr();
        uint256 boundary = NUMBER_UNSHIFTED_ZK + 1;

        for (uint256 i = 0; i < LOG_N - 1; ++i) {
            mem.posInvertedDenominator = inv[INV_POS + i];
            mem.negInvertedDenominator = inv[INV_NEG + i];

            mem.scalingFactorPos = mem.batchingChallenge * mem.posInvertedDenominator;
            mem.scalingFactorNeg = mem.batchingChallenge * shplonkNu * mem.negInvertedDenominator;
            scalars[boundary + i] = mem.scalingFactorNeg.neg() + mem.scalingFactorPos.neg();

            Fr accumContribution = mem.scalingFactorNeg * geminiAEvaluations[i + 1];
            accumContribution = accumContribution + mem.scalingFactorPos * foldPosEvaluations[i + 1];
            mem.constantTermAccumulator = mem.constantTermAccumulator + accumContribution;

            mem.batchingChallenge = mem.batchingChallenge * shplonkNu * shplonkNu;
        }

        boundary += LOG_N - 1;

        mem.denominators[0] = inv[INV_IPA];
        mem.denominators[1] = inv[INV_IPA + 1];
        mem.denominators[2] = mem.denominators[0];
        mem.denominators[SMALL_IPA_BOUNDARY_OPENING_IDX] = inv[INV_IPA + 2];
        mem.denominators[NUM_SMALL_IPA_OPENING_CLAIMS - 1] = mem.denominators[0];

        Fr[4] memory libraPolyEvals = s.proof.libraPolyEvals;

        for (uint256 i = 0; i < SMALL_IPA_BOUNDARY_OPENING_IDX; i++) {
            Fr scalingFactor = mem.denominators[i] * mem.batchingChallenge;
            mem.batchingScalars[i] = scalingFactor.neg();
            mem.batchingChallenge = mem.batchingChallenge * shplonkNu;
            mem.constantTermAccumulator = mem.constantTermAccumulator + scalingFactor * libraPolyEvals[i];
        }

        {
            Fr scalingFactor = mem.denominators[SMALL_IPA_BOUNDARY_OPENING_IDX] * mem.batchingChallenge;
            mem.batchingScalars[SMALL_IPA_BOUNDARY_OPENING_IDX] = scalingFactor.neg();
            mem.batchingChallenge = mem.batchingChallenge * shplonkNu;
        }

        for (uint256 i = SMALL_IPA_BOUNDARY_OPENING_IDX + 1; i < NUM_SMALL_IPA_OPENING_CLAIMS; i++) {
            Fr scalingFactor = mem.denominators[i] * mem.batchingChallenge;
            mem.batchingScalars[i] = scalingFactor.neg();
            mem.batchingChallenge = mem.batchingChallenge * shplonkNu;
            mem.constantTermAccumulator = mem.constantTermAccumulator + scalingFactor * libraPolyEvals[i - 1];
        }

        scalars[boundary] = mem.batchingScalars[0];
        scalars[boundary + 1] =
            mem.batchingScalars[1] + mem.batchingScalars[2] + mem.batchingScalars[SMALL_IPA_BOUNDARY_OPENING_IDX];
        scalars[boundary + 2] = mem.batchingScalars[NUM_SMALL_IPA_OPENING_CLAIMS - 1];

        boundary += AVM_LIBRA_COMMITMENTS;

        scalars[boundary++] = mem.constantTermAccumulator;

        scalars[boundary] = shplonkZ;

        s.scalars = scalars;
        s.stage = AVM_STAGE_SHPLEMINI;
    }
}

/// Stage 6: Barretenberg's checkEvalsConsistency (small-subgroup IPA),
/// resumable over its terms, `maxTerms` per call.
///
/// The EVM verifier inverts all SUBGROUP_SIZE denominators r * g^-i - 1. Only
/// i in [0, 9 * LOG_N] (where the challenge polynomial's Lagrange coefficient
/// can be nonzero) and i = SUBGROUP_SIZE - 1 (lagrangeLast) are used. The
/// others are nonzero whenever r^SUBGROUP_SIZE != 1, which is required first
/// (GeminiChallengeInSubgroup), so skipping their inversion changes no outcome.
library AvmConsistencyLib {
    using FrLib for Fr;

    uint256 internal constant LAGRANGE_TERMS = 1 + AVM_LIBRA_UNIVARIATES_LENGTH * LOG_N;

    function check(AvmVerifierState storage s, uint256 maxTerms) external {
        _bindStorage(s);
        require(s.stage == AVM_STAGE_SHPLEMINI, Errors.ConsistencyCheckFailed());

        uint256 start = s.consistencyCursor;
        uint256 end = start + maxTerms;
        if (end > LAGRANGE_TERMS) {
            end = LAGRANGE_TERMS;
        }
        require(end > start, Errors.ConsistencyCheckFailed());
        bool last = end == LAGRANGE_TERMS;

        Fr one = Fr.wrap(1);
        Fr geminiR = s.tp.geminiR;

        Fr vanishingPolyEval = geminiR.pow(SUBGROUP_SIZE) - one;
        require(vanishingPolyEval != Fr.wrap(0), Errors.GeminiChallengeInSubgroup());

        Fr rootPower;
        Fr challengePolyEval;
        if (start == 0) {
            rootPower = one;
            challengePolyEval = Fr.wrap(0);
        } else {
            rootPower = s.consistencyRootPower;
            challengePolyEval = s.consistencyEval;
        }

        // Denominators r g^-idx - 1 for this call's terms; on the last call
        // also r g^-(SUBGROUP_SIZE-1) - 1 = r g - 1 and SUBGROUP_SIZE.
        uint256 count = end - start;
        Fr[] memory inv = new Fr[](count + (last ? 2 : 0));
        for (uint256 k = 0; k < count; k++) {
            inv[k] = rootPower * geminiR - one;
            rootPower = rootPower * SUBGROUP_GENERATOR_INVERSE;
        }
        if (last) {
            inv[count] = SUBGROUP_GENERATOR * geminiR - one;
            inv[count + 1] = Fr.wrap(SUBGROUP_SIZE);
        }
        AvmFr.batchInvert(inv);

        // challengePolyLagrange: [1, then per round 1, u, u^2, ..., u^8], zero afterwards
        Fr lagrange;
        for (uint256 k = 0; k < count; k++) {
            uint256 idx = start + k;
            if (idx == 0) {
                lagrange = one;
            } else {
                uint256 round = (idx - 1) / AVM_LIBRA_UNIVARIATES_LENGTH;
                uint256 power = (idx - 1) % AVM_LIBRA_UNIVARIATES_LENGTH;
                Fr u = s.tp.sumCheckUChallenges[round];
                if (power == 0) {
                    lagrange = one;
                } else if (k == 0) {
                    lagrange = one;
                    for (uint256 j = 0; j < power; j++) {
                        lagrange = lagrange * u;
                    }
                } else {
                    lagrange = lagrange * u;
                }
            }
            challengePolyEval = challengePolyEval + lagrange * inv[k];
        }

        Fr firstInverse = start == 0 ? inv[0] : s.consistencyFirstInverse;
        if (!last) {
            s.consistencyCursor = end;
            s.consistencyRootPower = rootPower;
            s.consistencyEval = challengePolyEval;
            s.consistencyFirstInverse = firstInverse;
            return;
        }

        Fr[4] memory libraPolyEvals = s.proof.libraPolyEvals;
        Fr libraEval = s.proof.libraEvaluation;

        Fr numerator = vanishingPolyEval * inv[count + 1];
        challengePolyEval = challengePolyEval * numerator;
        Fr lagrangeFirst = firstInverse * numerator;
        Fr lagrangeLast = inv[count] * numerator;

        Fr diff = lagrangeFirst * libraPolyEvals[2];

        diff = diff + (geminiR - SUBGROUP_GENERATOR_INVERSE)
            * (libraPolyEvals[1] - libraPolyEvals[2] - libraPolyEvals[0] * challengePolyEval);
        diff = diff + lagrangeLast * (libraPolyEvals[2] - libraEval) - vanishingPolyEval * libraPolyEvals[3];

        require(diff == Fr.wrap(0), Errors.ConsistencyCheckFailed());
        s.consistencyCursor = end;
        s.stage = AVM_STAGE_CONSISTENCY;
    }
}

/// Stage 7: the Shplemini batch MSM, resumable across calls.
library AvmMsmLib {
    function step(AvmVerifierState storage s, uint256 maxPoints) external {
        _bindStorage(s);
        require(s.stage == AVM_STAGE_CONSISTENCY, Errors.ShpleminiFailed());

        uint256 i = s.msmCursor;
        uint256 end = i + maxPoints;
        if (end > AVM_MSM_SIZE) {
            end = AVM_MSM_SIZE;
        }

        Honk.G1Point[28] memory vkPoints = verificationKeyPoints();
        Honk.G1Point memory acc = s.msmAcc;
        for (; i < end; ++i) {
            Honk.G1Point memory base = commitment(s, vkPoints, i);
            acc = ecAdd(acc, ecMul(s.scalars[i], base));
        }
        s.msmAcc = acc;
        s.msmCursor = end;
        if (end == AVM_MSM_SIZE) {
            s.stage = AVM_STAGE_MSM;
        }
    }

    /// The VK commitments at MSM positions 2..29.
    function verificationKeyPoints() internal pure returns (Honk.G1Point[28] memory) {
        Honk.VerificationKey memory vk = HonkVerificationKey.loadVerificationKey();
        return [
            vk.s1,
            vk.s2,
            vk.s3,
            vk.s4,
            vk.id1,
            vk.id2,
            vk.id3,
            vk.id4,
            vk.lagrangeFirst,
            vk.lagrangeLast,
            vk.qLookup,
            vk.t1,
            vk.t2,
            vk.t3,
            vk.t4,
            vk.qm,
            vk.qr,
            vk.qo,
            vk.qc,
            vk.ql,
            vk.q4,
            vk.qArith,
            vk.qDeltaRange,
            vk.qElliptic,
            vk.qMemory,
            vk.qNnf,
            vk.qPoseidon2External,
            vk.qPoseidon2Internal
        ];
    }

    /// The i-th MSM commitment, in BaseZKHonkVerifier.verifyShplemini's order.
    function commitment(AvmVerifierState storage s, Honk.G1Point[28] memory vkPoints, uint256 i)
        internal
        view
        returns (Honk.G1Point memory)
    {
        if (i == 0) return s.proof.shplonkQ;
        if (i == 1) return s.proof.geminiMaskingPoly;
        if (i < 30) return vkPoints[i - 2];
        if (i == 30) return s.proof.w1;
        if (i == 31) return s.proof.w2;
        if (i == 32) return s.proof.w3;
        if (i == 33) return s.proof.w4;
        if (i == 34) return s.proof.zPerm;
        if (i == 35) return s.proof.lookupInverses;
        if (i == 36) return s.proof.lookupReadCounts;
        if (i == 37) return s.proof.lookupReadTags;
        uint256 boundary = NUMBER_UNSHIFTED_ZK + 1;
        if (i < boundary + LOG_N - 1) return s.proof.geminiFoldComms[i - boundary];
        boundary += LOG_N - 1;
        if (i < boundary + AVM_LIBRA_COMMITMENTS) return s.proof.libraCommitments[i - boundary];
        boundary += AVM_LIBRA_COMMITMENTS;
        if (i == boundary) return Honk.G1Point({x: 1, y: 2});
        return s.proof.kzgQuotient;
    }
}

contract HonkVerifier {
    using FrLib for Fr;

    AvmVerifierState internal s;

    function verifyLoad(bytes calldata proof0, bytes calldata proof1, bytes calldata proof2) external {
        AvmLoadLib.load(s, proof0, proof1, proof2);
    }

    function verifyTranscript(bytes32[] calldata publicInputs) external {
        AvmLoadLib.transcript(s, publicInputs);
    }

    function verifySumcheckRounds(uint256 maxRounds) external {
        AvmSumcheckLib.rounds(s, maxRounds);
    }

    function verifySumcheckRelations() external {
        AvmRelationsLib.relations(s);
    }

    function verifyShpleminiPrepare() external {
        AvmShpleminiLib.prepare(s);
    }

    function verifyConsistency(uint256 maxTerms) external {
        AvmConsistencyLib.check(s, maxTerms);
    }

    function verifyMsm(uint256 maxPoints) external {
        AvmMsmLib.step(s, maxPoints);
    }

    /// Stage 8: recursion aggregation and the pairing check.
    function verifyFinalize() external {
        require(s.stage == AVM_STAGE_MSM, Errors.ShpleminiFailed());

        Honk.G1Point memory p0 = s.msmAcc;
        Honk.G1Point memory p1 = negateInplace(s.proof.kzgQuotient);

        Fr[PAIRING_POINTS_SIZE] memory pairingPointObject = s.proof.pairingPointObject;
        if (!arePairingPointsDefault(pairingPointObject)) {
            Fr recursionSeparator = generateRecursionSeparator(pairingPointObject, p0, p1);
            (Honk.G1Point memory P_0_other, Honk.G1Point memory P_1_other) =
                convertPairingPointsToG1(pairingPointObject);

            rejectPointAtInfinity(P_0_other);
            rejectPointAtInfinity(P_1_other);

            p0 = mulWithSeperator(p0, P_0_other, recursionSeparator);
            p1 = mulWithSeperator(p1, P_1_other, recursionSeparator);
        }

        require(pairing(p0, p1), Errors.ShpleminiFailed());
        s.stage = AVM_STAGE_VERIFIED;
    }

    function stage() external view returns (uint256) {
        return s.stage;
    }


    function verified() external view returns (bool) {
        return s.stage == AVM_STAGE_VERIFIED;
    }
}
