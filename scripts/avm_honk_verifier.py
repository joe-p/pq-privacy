#!/usr/bin/env python3
"""Build the staged AVM UltraHonk verifier from a Barretenberg Verifier.sol.

Barretenberg's generated verifier is one EVM contract that verifies a proof in
a single call. On the AVM that call cannot work: the proof is larger than one
AVM value, the program is larger than 16 KiB, and the ~400 field inversions
alone cost millions of opcodes. `scripts/avm/HonkVerifierAvm.sol` holds a
staged replacement for Barretenberg's `BaseZKHonkVerifier`/`HonkVerifier`.

This script keeps everything in the generated file up to
`abstract contract BaseZKHonkVerifier` (the circuit's verification key and
Barretenberg's libraries, unchanged) and appends the staged verifier. It is
strict: if the generated layout no longer matches what the template was
written against, it fails rather than emit a verifier that might not verify
the same statement.

Usage: avm_honk_verifier.py INPUT.sol OUTPUT.sol
"""

from __future__ import annotations

import sys
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parent / "avm" / "HonkVerifierAvm.sol"

BASE_CONTRACT = "abstract contract BaseZKHonkVerifier"

# Declarations the template uses from the generated prefix.
REQUIRED_IN_PREFIX = [
    "uint256 constant N = ",
    "uint256 constant LOG_N = ",
    "uint256 constant NUMBER_OF_PUBLIC_INPUTS = ",
    "uint256 constant VK_HASH = ",
    "library HonkVerificationKey",
    "function loadVerificationKey() internal pure returns (Honk.VerificationKey memory)",
    "library FrLib",
    "library Honk",
    "struct ZKProof",
    "struct ZKTranscript",
    "library ZKTranscriptLib",
    # AvmLoadLib.generateTranscript repeats this body using the internal
    # helpers; the check pins the sequence it mirrors.
    """        (t.relationParameters, previousChallenge) =
            generateRelationParametersChallenges(proof, publicInputs, vkHash, publicInputsSize, previousChallenge);

        (t.alphas, previousChallenge) = generateAlphaChallenges(previousChallenge, proof);

        (t.gateChallenges, previousChallenge) = generateGateChallenges(previousChallenge, logN);
        (t.libraChallenge, previousChallenge) = generateLibraChallenge(previousChallenge, proof);
        (t.sumCheckUChallenges, previousChallenge) = generateSumcheckChallenges(proof, previousChallenge, logN);

        (t.rho, previousChallenge) = generateRhoChallenge(proof, previousChallenge);

        (t.geminiR, previousChallenge) = generateGeminiRChallenge(proof, previousChallenge, logN);

        (t.shplonkNu, previousChallenge) = generateShplonkNuChallenge(proof, previousChallenge, logN);

        (t.shplonkZ, previousChallenge) = generateShplonkZChallenge(proof, previousChallenge);
        return t;
""",
    "library RelationsLib",
    "function accumulateRelationEvaluations(",
    "library CommitmentSchemeLib",
    "struct ShpleminiIntermediates",
    "function computeSquares(",
    "function ecMul(",
    "function ecAdd(",
    "function pairing(",
    "function negateInplace(",
    "function convertPairingPointsToG1(",
    "function generateRecursionSeparator(",
    "function mulWithSeperator(",
    "function arePairingPointsDefault(",
    "function rejectPointAtInfinity(",
    "uint256 constant SUBGROUP_SIZE = 256;",
    "uint256 constant ZK_BATCHED_RELATION_PARTIAL_LENGTH = 9;",
    "uint256 constant NUMBER_UNSHIFTED_ZK = ",
    "uint256 constant NUMBER_TO_BE_SHIFTED = 5;",
]

# The parts of the generated verifier the template re-implements. If any of
# these changes shape, the template must be reviewed against it.
REQUIRED_IN_REPLACED = [
    "function verify(bytes calldata proof, bytes32[] calldata publicInputs)",
    "function computePublicInputDelta(",
    "function verifySumcheck(",
    "function computeNextTargetSum(",
    "function verifyShplemini(",
    "function checkEvalsConsistency(",
    "function batchMul(",
    "function calculateProofSize(",
    "uint256 internal constant SHIFTED_COMMITMENTS_START = 30;",
    "uint256 internal constant LIBRA_COMMITMENTS = 3;",
    "uint256 internal constant LIBRA_UNIVARIATES_LENGTH = 9;",
    "uint256 internal constant PERMUTATION_ARGUMENT_VALUE_SEPARATOR = 1 << 28;",
    "$MSMSize = NUMBER_UNSHIFTED_ZK + _logN + LIBRA_COMMITMENTS + 2;",
    "contract HonkVerifier is BaseZKHonkVerifier(N, LOG_N, VK_HASH, NUMBER_OF_PUBLIC_INPUTS)",
]


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2

    source = Path(sys.argv[1]).read_text()
    output = Path(sys.argv[2])

    cut = source.find(BASE_CONTRACT)
    if cut < 0:
        print(f"error: '{BASE_CONTRACT}' not found; the Barretenberg layout changed", file=sys.stderr)
        return 1
    prefix, replaced = source[:cut], source[cut:]

    missing = [s for s in REQUIRED_IN_PREFIX if s not in prefix]
    missing += [s for s in REQUIRED_IN_REPLACED if s not in replaced]
    if missing:
        print("error: the generated verifier does not match the AVM template:", file=sys.stderr)
        for item in missing:
            print(f"  missing: {item}", file=sys.stderr)
        return 1

    output.write_text(prefix + TEMPLATE.read_text())
    print(f"prepared {output}: Barretenberg libraries + staged AVM verifier")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
