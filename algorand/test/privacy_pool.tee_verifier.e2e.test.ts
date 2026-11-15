import algosdk from 'algosdk'
import { beforeAll, describe, expect, it } from 'vitest'
import { POOL_TEE_METHODS, signTeeAttestation, TeeVerifier } from '../src/tee-verifier'
import type { TestPrivacyPoolClient } from '../generated/TestPrivacyPoolClient'
import {
  applyAccessList,
  bootstrap,
  DEFAULT_POOL_FEE,
  defaultEpochs,
  depositNote,
  deployApp,
  enclave,
  getProoflessRelayer,
  getProoflessVerifier,
  lastRoot,
  localnet,
  ownerChainAddressField,
  requireLocalnet,
  teeVerifierKeys,
  signerPayment,
  spendNote,
  stageStatement,
  withdrawNote,
  type Account,
} from './helpers'

/**
 * The `TeeVerifier` logic sig as the pool's TEE verifier.
 *
 * The enclave key is emulated: `enclave` stands in for the key `sgx-app` derives
 * from its sealed seed, and its signatures are produced here instead of inside
 * the enclave. Everything else is the real path - the logic sig is assembled by
 * algod and executed by the network, and `PrivacyPool` binds the attested public
 * inputs to the grouped verifier transaction.
 */

/** Stand-ins for `sha256(verifier.pkv)`, one per circuit */
const DEPOSIT_KEY_DIGEST = new Uint8Array(32).fill(0xd0)
const SPEND_KEY_DIGEST = new Uint8Array(32).fill(0x51)
const WITHDRAW_KEY_DIGEST = new Uint8Array(32).fill(0x77)

const DEPOSIT_AMOUNT = 5_000_000n
const WITHDRAWN = 1_000_000n

let tee: TeeVerifier
let appClient: TestPrivacyPoolClient
let appAddress: algosdk.Address
let creator: Account
let user: Account
let feePayer: Account
let verifier: Account

/** The enclave's attestation of a statement, as a TEE call's note */
function attest(verifierKeyDigest: Uint8Array, publicInputs: Uint8Array, secretKey = enclave.sk): Uint8Array {
  return signTeeAttestation({ secretKey, verifierKeyDigest, publicInputs })
}

/** A group opener that pays every fee, so no logic sig needs a balance */
function feePayerPayment() {
  return localnet.composer().addPayment({
    sender: feePayer,
    receiver: feePayer.address.toString(),
    amount: 0n,
    feePercent: 1,
  })
}

/** The pool's fee coverage: a zero amount payment from the TEE, closing back to the pool */
function feeCoverage() {
  return {
    sender: tee.sender(),
    receiver: appAddress.toString(),
    amount: 0n,
    closeRemainderTo: appAddress.toString(),
    staticFee: 0n,
  }
}

/** The reason the logic sig rejected the group, from its TEAL assert message */
async function rejection(execute: Promise<unknown>): Promise<string> {
  try {
    await execute
  } catch (error) {
    if (!(error instanceof Error)) throw error
    return tee.rejectionReason(error) ?? error.message
  }
  throw new Error('expected the group to be rejected')
}

beforeAll(async () => {
  await requireLocalnet()

  const methods = [
    { signature: POOL_TEE_METHODS.deposit, verifierKeyDigest: DEPOSIT_KEY_DIGEST },
    { signature: POOL_TEE_METHODS.spend, verifierKeyDigest: SPEND_KEY_DIGEST },
    { signature: POOL_TEE_METHODS.withdraw, verifierKeyDigest: WITHDRAW_KEY_DIGEST },
  ]

  const deployed = await deployApp({ funding: 5_000_000n, methods })
  appClient = deployed.appClient
  appAddress = deployed.appAddress
  creator = deployed.creator
  verifier = await getProoflessVerifier()
  feePayer = await localnet.generateAccount({ fund: 10_000_000n })
  user = await localnet.generateAccount({ fund: 100_000_000n })

  tee = await TeeVerifier.compile(localnet.algod, {
    ed25519PublicKey: enclave.addr.publicKey,
    methods,
    poolAppId: appClient.appId,
  })

  await bootstrap(appClient, creator, [tee])
})

describe('TeeVerifier logic sig', () => {
  it('is the bootstrapped TEE verifier', async () => {
    expect(await teeVerifierKeys(appClient)).toContain(tee.address.toString())
    // The pool requires a TEE attestation note on every call it reads public inputs from
    expect(tee.program.length).toBeGreaterThan(0)
  })

  it('deposits with an attested deposit proof', async () => {
    const publicInputs = depositNote({ utxoLeaf: 1_001n, depositAmount: DEPOSIT_AMOUNT })
    await stageStatement(appClient, 'deposit', await getProoflessRelayer(), publicInputs, { verifier })

    await feePayerPayment()
      .addMethodCall(
        appClient.params.deposit({
          sender: tee.sender(),
          staticFee: 0n,
          note: attest(DEPOSIT_KEY_DIGEST, publicInputs),
          args: {
            payment: { sender: user, receiver: appAddress.toString(), amount: DEPOSIT_AMOUNT, staticFee: 0n },
          },
        }),
      )
      .execute(localnet.algod)

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(1n)
    expect((await appClient.state.global()).keys.poolLiability).toBe(DEPOSIT_AMOUNT)
  })

  it('spends with an attested spend proof', async () => {
    const root = await lastRoot(appClient)
    const ownerChainAddress = ownerChainAddressField(user)
    const publicInputs = spendNote({
      utxoRoots: [root],
      nullifiers: [1_002n, 1_003n],
      utxoLeaves: [1_004n, 1_005n],
      fee: DEFAULT_POOL_FEE,
      ownerChainAddress,
    })
    const stager = await getProoflessRelayer()
    await stageStatement(appClient, 'spend', stager, publicInputs, { verifier })
    const ownerAuth = await signerPayment(user, appAddress)
    const epochs = await defaultEpochs(appClient, 2)

    const composer = feePayerPayment()
    composer.populateAppCallResources = false
    const result = await composer
      .addMethodCall(
        appClient.params.spend({
          sender: tee.sender(),
          staticFee: 0n,
          note: attest(SPEND_KEY_DIGEST, publicInputs),
          args: {
            utxoOwnerChainAddressTxn: ownerAuth,
            rootEpochs: epochs,
          },
          access: applyAccessList({
            appClient,
            circuit: 'spend',
            publicInputs,
            sender: tee,
            stager,
            verifierKeyDigest: SPEND_KEY_DIGEST,
            rootEpochs: epochs,
            currentEpoch: epochs[0],
          }),
        }),
      )
      // The pool's fee coverage requires the TEE to send this payment itself
      .addPayment(feeCoverage())
      .execute(localnet.algod)
    expect(result.confirmedRound).toBeGreaterThan(0n)

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(3n)
    expect((await appClient.state.global()).keys.poolLiability).toBe(
      DEPOSIT_AMOUNT - DEFAULT_POOL_FEE,
    )

    const boxes = await appClient.state.box()
    expect(boxes.maps.nullifiers.map((entry) => entry.key)).toEqual(expect.arrayContaining([1_002n, 1_003n]))
  })

  it('withdraws with an attested withdrawal proof', async () => {
    const root = await lastRoot(appClient)
    const publicInputs = withdrawNote({
      utxoRoots: [root],
      nullifiers: [1_006n, 1_007n],
      utxoLeaf: 1_008n,
      recipient: appAddress.toString(),
      withdrawAmount: WITHDRAWN,
      fee: DEFAULT_POOL_FEE,
      ownerChainAddress: ownerChainAddressField(user),
    })
    const stager = await getProoflessRelayer()
    await stageStatement(appClient, 'withdraw', stager, publicInputs, { verifier })
    const ownerAuth = await signerPayment(user, appAddress)
    const epochs = await defaultEpochs(appClient, 2)

    const composer = feePayerPayment()
    composer.populateAppCallResources = false
    await composer
      .addMethodCall(
        appClient.params.withdraw({
          sender: tee.sender(),
          staticFee: 0n,
          note: attest(WITHDRAW_KEY_DIGEST, publicInputs),
          args: {
            utxoOwnerChainAddressTxn: ownerAuth,
            rootEpochs: epochs,
            recipient: appAddress.toString(),
          },
          access: applyAccessList({
            appClient,
            circuit: 'withdraw',
            publicInputs,
            sender: tee,
            stager,
            verifierKeyDigest: WITHDRAW_KEY_DIGEST,
            recipient: appAddress.toString(),
            rootEpochs: epochs,
            currentEpoch: epochs[0],
          }),
        }),
      )
      .addPayment(feeCoverage())
      .execute(localnet.algod)

    expect((await appClient.state.keys.utxoState()).treeIndex).toBe(4n)
    expect((await appClient.state.global()).keys.poolLiability).toBe(
      DEPOSIT_AMOUNT - DEFAULT_POOL_FEE - DEFAULT_POOL_FEE - WITHDRAWN,
    )
  })

  it('rejects an attestation whose signature was tampered with', async () => {
    const publicInputs = depositNote({ utxoLeaf: 1_101n, depositAmount: 200_000n })
    await stageStatement(appClient, 'deposit', await getProoflessRelayer(), publicInputs, { verifier })
    const note = attest(DEPOSIT_KEY_DIGEST, publicInputs)
    note[0] ^= 0x01

    const reason = await rejection(
      feePayerPayment()
        .addMethodCall(
          appClient.params.deposit({
            sender: tee.sender(),
            staticFee: 0n,
            note,
            args: {
              payment: { sender: user, receiver: appAddress.toString(), amount: 200_000n, staticFee: 0n },
            },
          }),
        )
        .execute(localnet.algod),
    )
    expect(reason).toMatch(/TEE attestation signature is invalid/)
  })

  it('rejects an attestation signed by a key the logic sig does not pin', async () => {
    const publicInputs = depositNote({ utxoLeaf: 1_102n, depositAmount: 200_000n })
    await stageStatement(appClient, 'deposit', await getProoflessRelayer(), publicInputs, { verifier })
    const impostor = algosdk.generateAccount()

    const reason = await rejection(
      feePayerPayment()
        .addMethodCall(
          appClient.params.deposit({
            sender: tee.sender(),
            staticFee: 0n,
            note: attest(DEPOSIT_KEY_DIGEST, publicInputs, impostor.sk),
            args: {
              payment: { sender: user, receiver: appAddress.toString(), amount: 200_000n, staticFee: 0n },
            },
          }),
        )
        .execute(localnet.algod),
    )
    expect(reason).toMatch(/TEE attestation signature is invalid/)
  })

  it('rejects public inputs the enclave did not attest to', async () => {
    const attested = depositNote({ utxoLeaf: 1_103n, depositAmount: 200_000n })
    const substituted = depositNote({ utxoLeaf: 1_104n, depositAmount: 200_000n })
    await stageStatement(appClient, 'deposit', await getProoflessRelayer(), substituted, { verifier })

    // A valid attestation, but of a different statement: the logic sig only sees
    // the digest and accepts it, and the pool is what refuses to act on inputs
    // the enclave never signed.
    await expect(
      feePayerPayment()
        .addMethodCall(
          appClient.params.deposit({
            sender: tee.sender(),
            staticFee: 0n,
            note: attest(DEPOSIT_KEY_DIGEST, attested),
            args: {
              payment: { sender: user, receiver: appAddress.toString(), amount: 200_000n, staticFee: 0n },
            },
          }),
        )
        .execute(localnet.algod),
    ).rejects.toThrow(/pending statement not found/)
  })

  it('rejects an attestation for a circuit the method does not use', async () => {
    const root = await lastRoot(appClient)
    const publicInputs = spendNote({
      utxoRoots: [root],
      nullifiers: [1_105n, 1_106n],
      utxoLeaves: [1_107n, 1_108n],
      fee: DEFAULT_POOL_FEE,
      ownerChainAddress: ownerChainAddressField(user),
    })
    const stager = await getProoflessRelayer()
    await stageStatement(appClient, 'spend', stager, publicInputs, { verifier })
    const ownerAuth = await signerPayment(user, appAddress)
    const epochs = await defaultEpochs(appClient, 2)

    // The attestation names the deposit circuit's digest, so there is no pending
    // box under it. The box reference is for that digest, which lets the apply
    // call reach the existence check instead of failing on a missing reference.
    const composer = feePayerPayment()
    composer.populateAppCallResources = false
    const reason = await rejection(
      composer
        .addMethodCall(
          appClient.params.spend({
            sender: tee.sender(),
            staticFee: 0n,
            note: attest(DEPOSIT_KEY_DIGEST, publicInputs),
            args: {
              utxoOwnerChainAddressTxn: ownerAuth,
              rootEpochs: epochs,
            },
            access: applyAccessList({
              appClient,
              circuit: 'spend',
              publicInputs,
              sender: tee,
              stager,
              verifierKeyDigest: DEPOSIT_KEY_DIGEST,
              rootEpochs: epochs,
              currentEpoch: epochs[0],
            }),
          }),
        )
        .addPayment(feeCoverage())
        .execute(localnet.algod),
    )
    expect(reason).toMatch(/pending statement not found/)
  })

  it('rejects methods the enclave cannot attest to', async () => {
    // Sealing an epoch is not a proof statement, so the enclave has nothing to
    // sign for it and the logic sig refuses the call even with a note attached.
    const reason = await rejection(
      feePayerPayment()
        .addMethodCall(
          appClient.params.sealEpoch({
            sender: tee.sender(),
            staticFee: 0n,
            note: attest(SPEND_KEY_DIGEST, new Uint8Array(32)),
          }),
        )
        .execute(localnet.algod),
    )
    expect(reason).toMatch(/method is not authorized by the enclave/)
  })

  it('only pays the pool', async () => {
    const elsewhere = await localnet.generateAccount({ fund: 0n })

    const reason = await rejection(
      feePayerPayment()
        .addPayment({
          sender: tee.sender(),
          receiver: appAddress.toString(),
          amount: 0n,
          // Closing the TEE's whole balance to somewhere other than the pool is
          // the one way its funds could leave
          closeRemainderTo: elsewhere.address.toString(),
          staticFee: 0n,
        })
        .execute(localnet.algod),
    )
    expect(reason).toMatch(/fee coverage must close to the pool/)
  })
})

/**
 * A separate pool for the N-of-M threshold tests, so their bootstrap threshold
 * does not change the single-signature behaviour above.
 */
describe('TEE threshold', () => {
  const THRESHOLD_KEY_DIGEST = new Uint8Array(32).fill(0xa7)
  const THRESHOLD_DEPOSIT = 2_000_000n

  let thresholdApp: TestPrivacyPoolClient
  let thresholdAppAddress: algosdk.Address
  let thresholdCreator: Account
  let thresholdDepositor: Account
  let thresholdFeePayer: Account
  let thresholdVerifier: Account
  let thresholdEnclaves: Account[]
  let thresholdTees: TeeVerifier[]
  let impostorEnclave: Account
  let impostor: TeeVerifier

  function depositAttest(
    tee: TeeVerifier,
    enclaveKey: Account,
    publicInputs: Uint8Array,
    amount: bigint,
  ) {
    return localnet
      .composer()
      .addPayment({
        sender: thresholdFeePayer,
        receiver: thresholdFeePayer.address.toString(),
        amount: 0n,
        feePercent: 1,
      })
      .addMethodCall(
        thresholdApp.params.deposit({
          sender: tee.sender(),
          staticFee: 0n,
          note: attest(THRESHOLD_KEY_DIGEST, publicInputs, enclaveKey.sk),
          args: {
            payment: {
              sender: thresholdDepositor,
              receiver: thresholdAppAddress.toString(),
              amount,
              staticFee: 0n,
            },
          },
        }),
      )
      .execute(localnet.algod)
  }

  beforeAll(async () => {
    await requireLocalnet()

    const methods = [{ signature: POOL_TEE_METHODS.deposit, verifierKeyDigest: THRESHOLD_KEY_DIGEST }]
    const deployed = await deployApp({ funding: 5_000_000n, methods })
    thresholdApp = deployed.appClient
    thresholdAppAddress = deployed.appAddress
    thresholdCreator = deployed.creator
    thresholdVerifier = await getProoflessVerifier()
    thresholdFeePayer = await localnet.generateAccount({ fund: 10_000_000n })
    thresholdDepositor = await localnet.generateAccount({ fund: 10_000_000n })
    thresholdEnclaves = [
      algosdk.generateAccount(),
      algosdk.generateAccount(),
      algosdk.generateAccount(),
    ]

    thresholdTees = await Promise.all(
      thresholdEnclaves.map((key) =>
        TeeVerifier.compile(localnet.algod, {
          ed25519PublicKey: key.addr.publicKey,
          methods,
          poolAppId: thresholdApp.appId,
        }),
      ),
    )

    impostorEnclave = algosdk.generateAccount()
    impostor = await TeeVerifier.compile(localnet.algod, {
      ed25519PublicKey: impostorEnclave.addr.publicKey,
      methods,
      poolAppId: thresholdApp.appId,
    })

    // 2-of-3: any two distinct bootstrapped enclaves can commit a statement.
    await bootstrap(thresholdApp, thresholdCreator, thresholdTees, [thresholdVerifier], 2)
  })

  it('commits only when a second distinct TEE verifier attests', async () => {
    const publicInputs = depositNote({
      utxoLeaf: 2_101n,
      depositAmount: THRESHOLD_DEPOSIT,
    })
    const stager = await getProoflessRelayer()
    await stageStatement(thresholdApp, 'deposit', stager, publicInputs, {
      verifier: thresholdVerifier,
    })

    // A non-committing attestation cannot move the depositor's funds early.
    await expect(
      depositAttest(
        thresholdTees[0]!,
        thresholdEnclaves[0]!,
        publicInputs,
        THRESHOLD_DEPOSIT,
      ),
    ).rejects.toThrow(/only the committing attestation may fund the deposit/)

    // The first attestation is recorded but does not move the tree or money.
    await depositAttest(thresholdTees[0]!, thresholdEnclaves[0]!, publicInputs, 0n)
    expect((await thresholdApp.state.keys.utxoState()).treeIndex).toBe(0n)
    expect((await thresholdApp.state.global()).keys.poolLiability).toBe(0n)

    // The same sender cannot satisfy the quorum by replaying its attestation.
    await expect(
      depositAttest(thresholdTees[0]!, thresholdEnclaves[0]!, publicInputs, 0n),
    ).rejects.toThrow(/tee verifier has already attested/)

    // A different sender reaches the threshold and commits in the same call.
    await depositAttest(
      thresholdTees[1]!,
      thresholdEnclaves[1]!,
      publicInputs,
      THRESHOLD_DEPOSIT,
    )

    expect((await thresholdApp.state.keys.utxoState()).treeIndex).toBe(1n)
    expect((await thresholdApp.state.global()).keys.poolLiability).toBe(
      THRESHOLD_DEPOSIT,
    )
  })

  it('rejects a TEE verifier that was not bootstrapped', async () => {
    const publicInputs = depositNote({
      utxoLeaf: 2_102n,
      depositAmount: THRESHOLD_DEPOSIT,
    })
    await stageStatement(
      thresholdApp,
      'deposit',
      await getProoflessRelayer(),
      publicInputs,
      { verifier: thresholdVerifier },
    )

    await expect(
      depositAttest(impostor, impostorEnclave, publicInputs, 0n),
    ).rejects.toThrow(/tee txn must be sent from authorized verifier/)
  })

  it('rejects an invalid bootstrap threshold', async () => {
    const deployed = await deployApp({
      methods: [{ signature: POOL_TEE_METHODS.deposit, verifierKeyDigest: THRESHOLD_KEY_DIGEST }],
    })

    await expect(
      bootstrap(deployed.appClient, deployed.creator, [thresholdTees[0]!], [thresholdVerifier], 0),
    ).rejects.toThrow(/tee threshold must be positive/)

    await expect(
      bootstrap(deployed.appClient, deployed.creator, [thresholdTees[0]!], [thresholdVerifier], 2),
    ).rejects.toThrow(/tee threshold exceeds tee verifier count/)

    await expect(
      bootstrap(
        deployed.appClient,
        deployed.creator,
        [thresholdTees[0]!, thresholdTees[0]!],
        [thresholdVerifier],
        1,
      ),
    ).rejects.toThrow(/duplicate tee verifier/)
  })
})
