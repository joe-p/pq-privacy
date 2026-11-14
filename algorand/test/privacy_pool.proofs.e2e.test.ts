import algosdk from 'algosdk'
import { beforeAll, describe, expect, it } from 'vitest'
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
import { PrivacyPoolClient } from '../generated/PrivacyPoolClient'
import {
  bootstrap,
  currentEpoch,
  DEFAULT_POOL_FEE,
  deployApp,
  lastRoot,
  localnet,
  requireLocalnet,
  signerPayment,
  verifierKeys,
  type Account,
} from './helpers'

/**
 * A proof-backed end-to-end run of the pool.
 *
 * Every pool method takes its arguments from the verifier transaction's note, so
 * each step here submits the real verification group - HonkVerifier logic sig
 * transactions carrying the proof and its public inputs - in the same Algorand
 * group as the app call. No root, nullifier, leaf, fee, address or amount is
 * passed as an app argument.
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
let appClient: PrivacyPoolClient
let appAddress: PrivacyPoolClient['appAddress']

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

async function submitDeposit(proof: Proof, depositAmount: bigint) {
  const { txns, verifierTxn } = await verifierGroup('deposit', proof)

  // The app call pays the group's fees: the verifier and donor logic sigs have
  // no balance, and the deposit payment is a static transfer.
  return composerWith(txns)
    .addMethodCall(
      appClient.params.deposit({
        sender: tee,
        staticFee: 0n,
        args: {
          zkVerifierTxn: verifierTxn,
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

  const deployed = await deployApp(5_000_000n)
  appClient = deployed.appClient
  appAddress = deployed.appAddress
  tee = deployed.sender

  // The authorized TEE sender submits the app calls, so it needs ALGO for its fees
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
    expect(await verifierKeys(appClient)).toEqual(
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

      const state = await appClient.state.global()
      expect(state.keys.treeIndex).toBe(2n)
      expect(state.keys.poolLiability).toBe(DEPOSIT_A + DEPOSIT_B)
      expect(await lastRoot(appClient)).not.toBe(emptyRoot)

      // The off-chain tree the spend proves against must match the on-chain one
      expect(fieldToHex(await lastRoot(appClient))).toBe(spendInputs.utxoRoots[0])
    },
    TEST_TIMEOUT,
  )

  it(
    'spends both notes into two notes owned by a second user',
    async () => {
      const { txns, verifierTxn } = await verifierGroup('spend_2x2', spendProof)
      const ownerAuth = await signerPayment(userA, appAddress, { close: true })
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await composerWith(txns)
        .addMethodCall(
          appClient.params.spend({
            sender: tee,
            staticFee: 0n,
            args: { zkVerifierTxn: verifierTxn, utxoOwnerChainAddressTxn: ownerAuth, rootEpochs: epochs },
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

      const state = await appClient.state.global()
      expect(state.keys.treeIndex).toBe(4n)
      expect(state.keys.poolLiability).toBe(SPEND_OUT_1 + SPEND_OUT_2)

      const boxes = await appClient.state.box()
      const stored = boxes.maps.nullifiers.map((entry) => fieldToHex(BigInt(entry.key.toString())))
      expect(stored).toEqual(expect.arrayContaining([...spendInputs.nullifiers]))
    },
    TEST_TIMEOUT,
  )

  it(
    'withdraws to a public recipient, authorized by the note owner',
    async () => {
      const { txns, verifierTxn } = await verifierGroup('withdraw', withdrawProof)
      const ownerAuth = await signerPayment(userB, appAddress)
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await composerWith(txns)
        .addMethodCall(
          appClient.params.withdraw({
            sender: tee,
            staticFee: 0n,
            args: {
              zkVerifierTxn: verifierTxn,
              utxoOwnerChainAddressTxn: ownerAuth,
              rootEpochs: epochs,
              recipient: recipient.address.toString(),
            },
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

      const state = await appClient.state.global()
      expect(state.keys.treeIndex).toBe(5n)
      expect(state.keys.poolLiability).toBe(CHANGE)

      const recipientInfo = await localnet.algod.accountInformation(recipient.address.toString()).do()
      expect(recipientInfo.amount).toBe(WITHDRAW_AMOUNT)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects a valid proof grouped with an unauthorized verifier',
    async () => {
      const { txns } = await verifierGroup('spend_2x2', spendProof)
      const ownerAuth = await signerPayment(userA, appAddress)
      // A plain account payment is not a verifier transaction
      const notAVerifier = await signerPayment(feePayer, appAddress)
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await expect(
        composerWith(txns)
          .addMethodCall(
            appClient.params.spend({
              sender: tee,
              staticFee: 0n,
              args: { zkVerifierTxn: notAVerifier, utxoOwnerChainAddressTxn: ownerAuth, rootEpochs: epochs },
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
      ).rejects.toThrow(/verifier txn must be sent from an authorized verifier/)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects a deposit proof note presented to the spend method',
    async () => {
      const { txns, verifierTxn } = await verifierGroup('deposit', depositA1Proof)
      const ownerAuth = await signerPayment(userA, appAddress)
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await expect(
        composerWith(txns)
          .addMethodCall(
            appClient.params.spend({
              sender: tee,
              staticFee: 0n,
              args: { zkVerifierTxn: verifierTxn, utxoOwnerChainAddressTxn: ownerAuth, rootEpochs: epochs },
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
      ).rejects.toThrow(/unexpected public input count/)
    },
    TEST_TIMEOUT,
  )

  it(
    'rejects replaying an already spent note',
    async () => {
      const { txns, verifierTxn } = await verifierGroup('spend_2x2', spendProof)
      const ownerAuth = await signerPayment(userA, appAddress)
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await expect(
        composerWith(txns)
          .addMethodCall(
            appClient.params.spend({
              sender: tee,
              staticFee: 0n,
              args: { zkVerifierTxn: verifierTxn, utxoOwnerChainAddressTxn: ownerAuth, rootEpochs: epochs },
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
      const { txns, verifierTxn } = await verifierGroup('withdraw', withdrawProof)
      const ownerAuth = await signerPayment(userB, appAddress)
      const elsewhere = await localnet.generateAccount({ fund: 0n })
      const epochs = [await currentEpoch(appClient), await currentEpoch(appClient)]

      await expect(
        composerWith(txns)
          .addMethodCall(
            appClient.params.withdraw({
              sender: tee,
              staticFee: 0n,
              args: {
                zkVerifierTxn: verifierTxn,
                utxoOwnerChainAddressTxn: ownerAuth,
                rootEpochs: epochs,
                recipient: elsewhere.address.toString(),
              },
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
