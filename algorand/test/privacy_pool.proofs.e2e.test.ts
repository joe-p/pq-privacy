import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import algosdk from 'algosdk'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { BackendType } from '@aztec-foundation/bb.js'
import { UltraHonkVerifier } from 'algorand-ultrahonk'
import {
  addressField,
  buildDepositInputs,
  buildSpend2x2Inputs,
  buildWithdrawInputs,
  buildVerificationGroup,
  circuits,
  createProver,
  encodePublicInputs,
  fieldToHex,
  noteCommitment,
  PoolTree,
  type DepositInputs,
  type PoolNote,
  type Proof,
  type Prover,
  type Spend2x2Inputs,
  type WithdrawInputs,
} from 'algorand-ultrahonk-sdk'
import { TestPrivacyPoolClient } from '../generated/TestPrivacyPoolClient'
import {
  encodeTeeAttestationMessage,
  POOL_TEE_METHODS,
  TeeVerifier,
  teeAttestationDigest,
  teeAttestationNote,
  type PoolCircuit,
} from '../src/tee-verifier'
import {
  applyAccessList,
  bootstrap,
  currentEpoch,
  DEFAULT_POOL_FEE,
  deployApp,
  lastRoot,
  localnet,
  pendingMbrPayment,
  requireLocalnet,
  signerPayment,
  teeAttestation,
  TEST_VERIFIER_KEY_DIGEST,
  zkVerifierKeys,
  type Account,
} from './helpers'
import {
  buildSgxBinaries,
  proveKitArtifacts,
  REPO_ROOT,
  SgxApp,
  sgxToolchainAvailable,
  type Attestation,
} from './sgx-enclave'

/**
 * A proof-backed end-to-end run of the pool.
 *
 * The stage methods take their arguments from the verifier transaction's note,
 * so each step here submits the real verification group - HonkVerifier logic sig
 * transactions carrying the proof and its public inputs - together with the
 * stage call. The apply call then consumes the pending statement in a separate
 * group. No root, nullifier, leaf, fee, address or amount is passed as an app
 * argument.
 *
 * Flow: two deposits owned by A, a 2-in / 2-out spend that hands the notes to B,
 * then a 2-in / 1-out withdrawal authorized by B.
 */

const DEPOSIT_A = 40_000_000n
const DEPOSIT_B = 60_000_000n
const SPEND_OUT_1 = 45_000_000n
const SPEND_OUT_2 = 54_800_000n
const WITHDRAW_AMOUNT = 99_000_000n
const CHANGE = 600_000n

const TEST_TIMEOUT = 900_000

const FIELD = (seed: string) => fieldToHex(BigInt(`0x${seed.repeat(32).slice(0, 64)}`))

let prover: Prover
let tee: Account
let userA: Account
let userB: Account
let recipient: Account
let feePayer: Account
let appClient: TestPrivacyPoolClient
let appAddress: TestPrivacyPoolClient['appAddress']

let noteA1: PoolNote
let noteA2: PoolNote
let depositA1Inputs: DepositInputs
let depositA2Inputs: DepositInputs
let spendInputs: Spend2x2Inputs
let withdrawInputs: WithdrawInputs

let depositA1Proof: Proof
let depositA2Proof: Proof
let spendProof: Proof
let withdrawProof: Proof

let depositVerifier: string
let spendVerifier: string
let withdrawVerifier: string

/** The full group a proof-backed call submits: the verifier transactions, then ours */
async function verifierGroup(
  circuit: keyof typeof circuits,
  proof: Proof,
): Promise<{ txns: algosdk.TransactionWithSigner[]; verifierTxn: algosdk.TransactionWithSigner }> {
  const built = await buildVerificationGroup({
    algod: localnet.algod,
    verificationKey: circuits[circuit].vk,
    proof: proof.proof,
    publicInputs: proof.publicInputs,
    feePayer,
  })
  const txns = await built.group.buildGroup(localnet.algod)
  // The composer assigns a group ID when it builds; clear it so the
  // transactions can join the larger group with our app calls.
  for (const txn of txns) (txn.txn as { group?: Uint8Array }).group = undefined

  const verifierTxn = txns.find((txn) => txn.txn.sender.toString() === built.verifierAddress.toString())
  if (verifierTxn === undefined) throw new Error('the verification group has no verifier transaction')

  // The verifier reads the proof from the notes of the transactions immediately
  // before it, so the chunk donors have to stay adjacent to the verifier. They
  // are passed as the first transaction argument, which puts them right before
  // it in the finished group; everything else goes earlier in the group.
  const verifierIndex = txns.indexOf(verifierTxn)
  const chunkDonors = txns.slice(0, built.plan.proofChunks)
  const others = txns.slice(built.plan.proofChunks + 1)
  if (verifierIndex !== built.plan.proofChunks) throw new Error('unexpected verifier position')

  return { txns: [...others, ...chunkDonors], verifierTxn }
}

/**
 * Open a group with the transaction that pays its fees.
 *
 * The verifier and budget-donor logic sigs have no balance and their
 * transactions are built with a zero fee, so one funded account covers the
 * group. `feePercent: 1` makes the composer compute that fee from the group's
 * simulated usage.
 *
 * The payer is separate from the TEE: a spend or withdrawal ends with the
 * app-paid fee coverage, and that payment closes the TEE's remainder to the app,
 * which would leave it unable to pay the next group's fee.
 */
function composerWith(txns: algosdk.TransactionWithSigner[]) {
  const composer = localnet.composer().addPayment({
    sender: feePayer,
    receiver: feePayer.address.toString(),
    amount: 0n,
    feePercent: 1,
  })
  for (const txn of txns) composer.addTransaction(txn)
  return composer
}

/**
 * Submit the group-1 stage call for a real UltraHonk verification group.
 *
 * The proof is verified on chain in this group, and the stage call records its
 * public inputs under the enclave digest. The TEE signature and all tree/money
 * effects are in a separate group.
 */
async function stageProof(
  client: TestPrivacyPoolClient,
  circuit: keyof typeof circuits,
  proof: Proof,
  stager: Account,
): Promise<algosdk.TransactionWithSigner> {
  const { txns, verifierTxn } = await verifierGroup(circuit, proof)
  const poolCircuit: PoolCircuit = circuit === 'spend_2x2' ? 'spend' : circuit
  const mbrPayment = await pendingMbrPayment(stager, client, poolCircuit)
  const composer = composerWith(txns)

  switch (poolCircuit) {
    case 'deposit':
      await composer
        .addMethodCall(
          client.params.stageDeposit({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn: verifierTxn, mbrPayment },
          }),
        )
        .execute(localnet.algod)
      break
    case 'spend':
      await composer
        .addMethodCall(
          client.params.stageSpend({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn: verifierTxn, mbrPayment },
          }),
        )
        .execute(localnet.algod)
      break
    case 'withdraw':
      await composer
        .addMethodCall(
          client.params.stageWithdraw({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn: verifierTxn, mbrPayment },
          }),
        )
        .execute(localnet.algod)
      break
  }

  return verifierTxn
}

/** A group-2 apply composer with its own fee payer, since the verifier group is gone */
function applyComposer(populateResources = true) {
  const composer = localnet.composer().addPayment({
    sender: feePayer,
    receiver: feePayer.address.toString(),
    amount: 0n,
    feePercent: 1,
  })
  // Spend/withdraw apply calls carry every resource in their access list.
  composer.populateAppCallResources = populateResources
  return composer
}

async function submitDeposit(proof: Proof, depositAmount: bigint) {
  const verifierTxn = await stageProof(appClient, 'deposit', proof, feePayer)

  return applyComposer()
    .addMethodCall(
      appClient.params.deposit({
        sender: tee,
        staticFee: 0n,
        // The TEE attests to the staged statement by its digest
        note: teeAttestation(verifierTxn.txn.note),
        args: {
          payment: {
            sender: userA,
            receiver: appAddress.toString(),
            amount: depositAmount,
            staticFee: 0n,
          },
        },
      }),
    )
    .execute(localnet.algod)
}

beforeAll(async () => {
  await requireLocalnet()

  prover = await createProver({ backend: BackendType.Wasm, threads: 1 })

  userA = await localnet.generateAccount({ fund: 200_000_000n })
  userB = await localnet.generateAccount({ fund: 0n })
  recipient = await localnet.generateAccount({ fund: 0n })
  feePayer = await localnet.generateAccount({ fund: 10_000_000n })

  const deployed = await deployApp({ funding: 5_000_000n })
  appClient = deployed.appClient
  appAddress = deployed.appAddress
  tee = deployed.sender

  // The authorized TEE verifier submits the app calls, so it needs ALGO for its fees
  await localnet
    .composer()
    .addPayment({
      sender: deployed.creator,
      receiver: tee.address.toString(),
      amount: 2_000_000n,
      feePercent: 1,
    })
    .execute(localnet.algod)

  depositVerifier = (await UltraHonkVerifier.compile(localnet.algod, circuits.deposit.vk)).address.toString()
  spendVerifier = (await UltraHonkVerifier.compile(localnet.algod, circuits.spend_2x2.vk)).address.toString()
  withdrawVerifier = (await UltraHonkVerifier.compile(localnet.algod, circuits.withdraw.vk)).address.toString()

  await bootstrap(appClient, deployed.creator, [tee], [
    { address: algosdk.Address.fromString(depositVerifier) },
    { address: algosdk.Address.fromString(spendVerifier) },
    { address: algosdk.Address.fromString(withdrawVerifier) },
  ])

  // A owns both deposits. The chain address is what the spend reveals and what
  // the contract binds to the authorization transaction's sender.
  const ownerChainAddressA = addressField(userA.address.publicKey)
  const ownerChainAddressB = addressField(userB.address.publicKey)

  noteA1 = { ownerSecretPreimage: FIELD('a1'), amount: DEPOSIT_A, blinding: FIELD('0a1'), ownerChainAddress: ownerChainAddressA }
  noteA2 = { ownerSecretPreimage: FIELD('a2'), amount: DEPOSIT_B, blinding: FIELD('0a2'), ownerChainAddress: ownerChainAddressA }

  depositA1Inputs = buildDepositInputs({ note: noteA1 })
  depositA2Inputs = buildDepositInputs({ note: noteA2 })

  const tree = new PoolTree([depositA1Inputs.utxoLeaf, depositA2Inputs.utxoLeaf])

  // The spend hands both notes to B, so the withdrawal must be authorized by B
  // even though A funded the pool.
  const toB1: PoolNote = {
    ownerSecretPreimage: FIELD('b1'),
    amount: SPEND_OUT_1,
    blinding: FIELD('0b1'),
    ownerChainAddress: ownerChainAddressB,
  }
  const toB2: PoolNote = {
    ownerSecretPreimage: FIELD('b2'),
    amount: SPEND_OUT_2,
    blinding: FIELD('0b2'),
    ownerChainAddress: ownerChainAddressB,
  }

  spendInputs = buildSpend2x2Inputs({
    inputs: [
      { note: noteA1, leafIndex: 0 },
      { note: noteA2, leafIndex: 1 },
    ],
    tree,
    outputs: [toB1, toB2],
    fee: DEFAULT_POOL_FEE,
  })

  const spentTree = new PoolTree([
    depositA1Inputs.utxoLeaf,
    depositA2Inputs.utxoLeaf,
    noteCommitment(toB1),
    noteCommitment(toB2),
  ])

  const change: PoolNote = {
    ownerSecretPreimage: FIELD('c1'),
    amount: CHANGE,
    blinding: FIELD('0c1'),
    ownerChainAddress: ownerChainAddressB,
  }

  withdrawInputs = buildWithdrawInputs({
    inputs: [
      { note: toB1, leafIndex: 2 },
      { note: toB2, leafIndex: 3 },
    ],
    tree: spentTree,
    change,
    withdrawRecipient: recipient.address.publicKey,
    withdrawAmount: WITHDRAW_AMOUNT,
    fee: DEFAULT_POOL_FEE,
  })

  depositA1Proof = await prover.deposit(depositA1Inputs)
  depositA2Proof = await prover.deposit(depositA2Inputs)
  spendProof = await prover.spend2x2(spendInputs)
  withdrawProof = await prover.withdraw(withdrawInputs)
}, TEST_TIMEOUT)

describe('proof-backed pool flows', () => {
  it('bootstraps one verifier key per circuit', async () => {
    expect(await zkVerifierKeys(appClient)).toEqual(
      expect.arrayContaining([depositVerifier, spendVerifier, withdrawVerifier]),
    )
  })

  it(
    'deposits two notes with proofs verified on chain',
    async () => {
      const emptyRoot = await lastRoot(appClient)
      expect(emptyRoot).not.toBe(0n)

      await submitDeposit(depositA1Proof, DEPOSIT_A)
      await submitDeposit(depositA2Proof, DEPOSIT_B)

      expect((await appClient.state.keys.utxoState()).treeIndex).toBe(2n)
      expect((await appClient.state.global()).keys.poolLiability).toBe(
        DEPOSIT_A + DEPOSIT_B,
      )
      expect(await lastRoot(appClient)).not.toBe(emptyRoot)

      // The off-chain tree the spend proves against must match the on-chain one
      expect(fieldToHex(await lastRoot(appClient))).toBe(spendInputs.utxoRoots[0])
    },
    TEST_TIMEOUT,
  )

  it(
    'spends both notes into two notes owned by a second user',
    async () => {
      const verifierTxn = await stageProof(appClient, 'spend_2x2', spendProof, feePayer)
      const ownerAuth = await signerPayment(userA, appAddress, { close: true })
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await applyComposer(false)
        .addMethodCall(
          appClient.params.spend({
            sender: tee,
            staticFee: 0n,
            // The TEE attests to the staged statement by its digest
            note: teeAttestation(verifierTxn.txn.note),
            args: {
              utxoOwnerChainAddressTxn: ownerAuth,
              rootEpochs: epochs,
            },
            access: applyAccessList({
              appClient,
              circuit: 'spend',
              publicInputs: spendProof.publicInputs,
              sender: tee,
              stager: feePayer,
              verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST,
              rootEpochs: epochs,
              currentEpoch: epochs[0],
            }),
          }),
        )
        .addPayment({
          sender: tee,
          receiver: appAddress.toString(),
          amount: 0n,
          closeRemainderTo: appAddress.toString(),
          staticFee: 0n,
        })
        .execute(localnet.algod)

      expect((await appClient.state.keys.utxoState()).treeIndex).toBe(4n)
      expect((await appClient.state.global()).keys.poolLiability).toBe(
        SPEND_OUT_1 + SPEND_OUT_2,
      )

      const boxes = await appClient.state.box()
      const stored = boxes.maps.nullifiers.map((entry) => fieldToHex(BigInt(entry.key.toString())))
      expect(stored).toEqual(expect.arrayContaining([...spendInputs.nullifiers]))
    },
    TEST_TIMEOUT,
  )

  it(
    'withdraws to a public recipient, authorized by the note owner',
    async () => {
      const verifierTxn = await stageProof(appClient, 'withdraw', withdrawProof, feePayer)
      const ownerAuth = await signerPayment(userB, appAddress)
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await applyComposer(false)
        .addMethodCall(
          appClient.params.withdraw({
            sender: tee,
            staticFee: 0n,
            // The TEE attests to the staged statement by its digest
            note: teeAttestation(verifierTxn.txn.note),
            args: {
              utxoOwnerChainAddressTxn: ownerAuth,
              rootEpochs: epochs,
              recipient: recipient.address.toString(),
            },
            access: applyAccessList({
              appClient,
              circuit: 'withdraw',
              publicInputs: withdrawProof.publicInputs,
              sender: tee,
              stager: feePayer,
              verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST,
              recipient: recipient.address.toString(),
              rootEpochs: epochs,
              currentEpoch: epochs[0],
            }),
          }),
        )
        .addPayment({
          sender: tee,
          receiver: appAddress.toString(),
          amount: 0n,
          closeRemainderTo: appAddress.toString(),
          staticFee: 0n,
        })
        .execute(localnet.algod)

      expect((await appClient.state.keys.utxoState()).treeIndex).toBe(5n)
      expect((await appClient.state.global()).keys.poolLiability).toBe(CHANGE)

      const recipientInfo = await localnet.algod.accountInformation(recipient.address.toString()).do()
      expect(recipientInfo.amount).toBe(WITHDRAW_AMOUNT)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects a valid proof grouped with an unauthorized verifier',
    async () => {
      const { txns } = await verifierGroup('spend_2x2', spendProof)
      // A plain account payment is not a verifier transaction
      const notAVerifier = await signerPayment(feePayer, appAddress)
      const mbrPayment = await pendingMbrPayment(feePayer, appClient, 'spend')

      await expect(
        composerWith(txns)
          .addMethodCall(
            appClient.params.stageSpend({
              sender: feePayer,
              staticFee: 0n,
              args: { zkVerifierTxn: notAVerifier, mbrPayment },
            }),
          )
          .execute(localnet.algod),
      ).rejects.toThrow(/verifier txn must be sent from an authorized verifier/)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects a deposit proof note presented to the spend method',
    async () => {
      const { txns, verifierTxn } = await verifierGroup('deposit', depositA1Proof)
      const mbrPayment = await pendingMbrPayment(feePayer, appClient, 'spend')

      await expect(
        composerWith(txns)
          .addMethodCall(
            appClient.params.stageSpend({
              sender: feePayer,
              staticFee: 0n,
              args: { zkVerifierTxn: verifierTxn, mbrPayment },
            }),
          )
          .execute(localnet.algod),
      ).rejects.toThrow(/unexpected public input count/)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects replaying an already spent note',
    async () => {
      const verifierTxn = await stageProof(appClient, 'spend_2x2', spendProof, feePayer)
      const ownerAuth = await signerPayment(userA, appAddress)
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await expect(
        applyComposer(false)
          .addMethodCall(
            appClient.params.spend({
              sender: tee,
              staticFee: 0n,
              // The TEE attests to the staged statement by its digest
              note: teeAttestation(verifierTxn.txn.note),
              args: {
                utxoOwnerChainAddressTxn: ownerAuth,
                rootEpochs: epochs,
              },
              access: applyAccessList({
                appClient,
                circuit: 'spend',
                publicInputs: spendProof.publicInputs,
                sender: tee,
                stager: feePayer,
                verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST,
                rootEpochs: epochs,
                currentEpoch: epochs[0],
              }),
            }),
          )
          .addPayment({
            sender: tee,
            receiver: appAddress.toString(),
            amount: 0n,
            closeRemainderTo: appAddress.toString(),
            staticFee: 0n,
          })
          .execute(localnet.algod),
      ).rejects.toThrow(/Nullifier already exists/)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects a withdrawal whose recipient does not match the proof',
    async () => {
      const verifierTxn = await stageProof(appClient, 'withdraw', withdrawProof, feePayer)
      const ownerAuth = await signerPayment(userB, appAddress)
      const elsewhere = await localnet.generateAccount({ fund: 0n })
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await expect(
        applyComposer(false)
          .addMethodCall(
            appClient.params.withdraw({
              sender: tee,
              staticFee: 0n,
              // The TEE attests to the staged statement by its digest
              note: teeAttestation(verifierTxn.txn.note),
              args: {
                utxoOwnerChainAddressTxn: ownerAuth,
                rootEpochs: epochs,
                recipient: elsewhere.address.toString(),
              },
              access: applyAccessList({
                appClient,
                circuit: 'withdraw',
                publicInputs: withdrawProof.publicInputs,
                sender: tee,
                stager: feePayer,
                verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST,
                recipient: elsewhere.address.toString(),
                rootEpochs: epochs,
                currentEpoch: epochs[0],
              }),
            }),
          )
          .addPayment({
            sender: tee,
            receiver: appAddress.toString(),
            amount: 0n,
            closeRemainderTo: appAddress.toString(),
            staticFee: 0n,
          })
          .execute(localnet.algod),
      ).rejects.toThrow(/recipient does not match the proof/)
    },
    TEST_TIMEOUT,
  )
})

/** The witness file the ProveKit deposit circuit expects, built from the SDK's deposit inputs */
function depositProverToml(inputs: DepositInputs): string {
  return [
    `out_owner_hash = "${inputs.outOwnerHash}"`,
    `out_amount = ${inputs.outAmount}`,
    `out_blinding = "${inputs.outBlinding}"`,
    `out_owner_chain_address = "${inputs.outOwnerChainAddress}"`,
    `utxo_leaf = "${inputs.utxoLeaf}"`,
    `deposit_amount = ${inputs.depositAmount}`,
    '',
  ].join('\n')
}

/**
 * The TEE attestation path end to end, through the enclave's real TCP socket.
 *
 * `./sgx-enclave` starts the `sgx-app` binary built for this machine (its mock SGX
 * backend: the sealing and signing code is the production path, only the CPU
 * instructions are emulated). The statement is proven twice - with ProveKit,
 * which is what the enclave verifies before it signs, and with UltraHonk, which
 * is what the pool's verifier transaction proves on chain - and both proofs must
 * commit to the same public inputs. The enclave's signature is then carried by
 * the `TeeVerifier` logic sig, which pins the enclave's Ed25519 key, and the pool,
 * which pins `sha256(verifier.pkv)` per method.
 *
 * This needs `cargo`, `nargo` and `provekit-cli`, so it is skipped when they are
 * not installed.
 */
describe.skipIf(!sgxToolchainAvailable())('TEE attestation over the sgx-app socket', () => {
  const ATTESTED_DEPOSIT = 7_000_000n

  let enclave: SgxApp
  let tee: TeeVerifier
  let attestedApp: TestPrivacyPoolClient
  let attestedAppAddress: algosdk.Address
  let attestedCreator: Account
  let depositor: Account
  let workspace: string
  /** The public inputs of the attested statement, as the verifier's note carries them */
  let statement: Uint8Array
  /** What the enclave signed, and its signature over it */
  let attestation: Attestation
  /** The note the TEE call carries: the signature, then the digest it covers */
  let attestationNote: Uint8Array
  let attestedProof: Proof

  beforeAll(async () => {
    workspace = path.join(REPO_ROOT, 'target', 'e2e', `sgx-tee-${process.pid}`)
    fs.rmSync(workspace, { recursive: true, force: true })
    fs.mkdirSync(workspace, { recursive: true })

    buildSgxBinaries()
    enclave = await SgxApp.start({
      sealedStatePath: path.join(workspace, '.sgx-sealed-state'),
      workDir: workspace,
    })

    depositor = await localnet.generateAccount({ fund: 200_000_000n })

    // The record the enclave will attest to: one deposit note
    const note: PoolNote = {
      ownerSecretPreimage: FIELD('d1'),
      amount: ATTESTED_DEPOSIT,
      blinding: FIELD('0d1'),
      ownerChainAddress: addressField(depositor.address.publicKey),
    }
    const inputs = buildDepositInputs({ note })

    // Prove it with ProveKit, the backend the enclave verifies
    const witness = path.join(workspace, 'deposit-Prover.toml')
    fs.writeFileSync(witness, depositProverToml(inputs))
    const provekit = proveKitArtifacts({
      package: 'deposit',
      out: path.join(workspace, 'provekit'),
      proverToml: witness,
    })

    // Prove the same record with UltraHonk, for the on-chain verifier
    attestedProof = await prover.deposit(inputs)
    statement = encodePublicInputs('deposit', {
      utxoLeaf: inputs.utxoLeaf,
      depositAmount: inputs.depositAmount,
    })
    expect(provekit.publicInputs).toEqual(statement)
    expect(attestedProof.publicInputs).toEqual(statement)

    // The enclave verifies the ProveKit proof and signs the digest of the
    // statement it proves
    attestation = await enclave.verifyAndSign(provekit)
    const verifierKeyDigest = createHash('sha256').update(provekit.verifierKey).digest()
    expect(attestation.message).toEqual(
      encodeTeeAttestationMessage({ verifierKeyDigest, publicInputs: statement }),
    )
    const attestationDigest = teeAttestationDigest(attestation.message)
    attestationNote = teeAttestationNote({
      signature: attestation.ed25519Signature,
      digest: attestationDigest,
    })

    // The pool is compiled with the circuit's verifier-key digest, which is what
    // its attestation check rebuilds the signed digest from
    const deployed = await deployApp({
      funding: 5_000_000n,
      methods: [{ signature: POOL_TEE_METHODS.deposit, verifierKeyDigest }],
    })
    attestedApp = deployed.appClient
    attestedAppAddress = deployed.appAddress
    attestedCreator = deployed.creator

    tee = await TeeVerifier.compile(localnet.algod, {
      ed25519PublicKey: enclave.ed25519PublicKey,
      methods: [{ signature: POOL_TEE_METHODS.deposit, verifierKeyDigest }],
      poolAppId: attestedApp.appId,
    })
    await bootstrap(
      attestedApp,
      attestedCreator,
      [{ address: tee.address }],
      [{ address: algosdk.Address.fromString(depositVerifier) }],
    )
  }, TEST_TIMEOUT)

  afterAll(() => {
    enclave?.stop()
  })

  it(
    'deposits a record the enclave verified and signed',
    async () => {
      await stageProof(attestedApp, 'deposit', attestedProof, feePayer)

      await applyComposer()
        .addMethodCall(
          attestedApp.params.deposit({
            sender: tee.sender(),
            staticFee: 0n,
            note: attestationNote,
            args: {
              payment: {
                sender: depositor,
                receiver: attestedAppAddress.toString(),
                amount: ATTESTED_DEPOSIT,
                staticFee: 0n,
              },
            },
          }),
        )
        .execute(localnet.algod)

      const state = await attestedApp.state.global()
      expect((await attestedApp.state.keys.utxoState()).treeIndex).toBe(1n)
      expect((await attestedApp.state.global()).keys.poolLiability).toBe(
        ATTESTED_DEPOSIT,
      )
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects an attestation for a different statement',
    async () => {
      // The same enclave signature, presented with another proven deposit: the
      // logic sig accepts it and the pool refuses to act on public inputs the
      // enclave never signed.
      await stageProof(attestedApp, 'deposit', depositA1Proof, feePayer)

      await expect(
        applyComposer()
          .addMethodCall(
            attestedApp.params.deposit({
              sender: tee.sender(),
              staticFee: 0n,
              note: attestationNote,
              args: {
                payment: {
                  sender: depositor,
                  receiver: attestedAppAddress.toString(),
                  amount: DEPOSIT_A,
                  staticFee: 0n,
                },
              },
            }),
          )
          .execute(localnet.algod),
      ).rejects.toThrow(/pending statement not found/)
    },
    TEST_TIMEOUT,
  )
})
