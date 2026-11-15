import algosdk from 'algosdk'
import { Localnet } from '@algosdk/future'
import {
  addressLimbs,
  encodePublicInputs,
  fieldToHex,
  type Field,
} from 'algorand-ultrahonk-sdk'
import {
  POOL_TEE_METHODS,
  SIGNAL_COUNTS,
  pendingBoxMbr,
  poolAllowedMethods,
  signTeeAttestation,
  type PoolCircuit,
  type TeeVerifierMethod,
} from '../src/tee-verifier'
import { poolApplyAccessList } from '../src/pool'
import { PrivacyPoolClient } from '../generated/PrivacyPoolClient'
import { TestPrivacyPoolClient } from '../generated/TestPrivacyPoolClient'

/** LocalNet, shared by the contract test suites */
export const localnet = new Localnet()

export const MIN_BALANCE = 100_000n

export const BN254_MOD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n

/** The default pool fee the synthetic tests use, which covers two nullifier boxes */
export const DEFAULT_POOL_FEE = 200_000n

export type Account = Awaited<ReturnType<typeof localnet.generateAccount>>

/** Anything with an Algorand address, such as a logic sig account */
export type AccountLike = { address: algosdk.Address }

/**
 * The enclave key the suites sign TEE attestations with, standing in for the
 * key `sgx-app` derives from its sealed seed.
 *
 * The proof-less suites use a plain account as the TEE verifier, so the account's
 * own transaction signature is what authorizes their calls and nothing checks
 * these attestation bytes. `privacy_pool.tee_verifier.e2e.test.ts` compiles the
 * `TeeVerifier` logic sig with this key and verifies them for real.
 */
export const enclave = algosdk.generateAccount()

/** A stand-in `sha256(verifier.pkv)`: the pool pins it per method, nothing else depends on it */
export const TEST_VERIFIER_KEY_DIGEST = new Uint8Array(32).fill(0x5a)

/**
 * The methods the proof-less suites pin: every pool method mapped to the same
 * stand-in verifier-key digest, which is what `teeAttestation` signs with by
 * default.
 */
export const TEST_TEE_METHODS: TeeVerifierMethod[] = [
  { signature: POOL_TEE_METHODS.deposit, verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST },
  { signature: POOL_TEE_METHODS.spend, verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST },
  { signature: POOL_TEE_METHODS.withdraw, verifierKeyDigest: TEST_VERIFIER_KEY_DIGEST },
]

/**
 * The note a TEE call carries: the enclave's Ed25519 signature over the SHA-512/256
 * digest of the attestation statement, followed by that digest.
 */
export function teeAttestation(
  publicInputs: Uint8Array,
  verifierKeyDigest: Uint8Array = TEST_VERIFIER_KEY_DIGEST,
): Uint8Array {
  return signTeeAttestation({
    secretKey: enclave.sk,
    verifierKeyDigest,
    publicInputs,
  })
}

export type DeployedApp = {
  creator: Account
  /** The authorized TEE verifier; it starts with no ALGO and relies on fee coverage */
  sender: Account
  /** A plain account allowed as a verifier, used by the proof-less tests */
  verifier: Account
  appClient: TestPrivacyPoolClient
  appAddress: TestPrivacyPoolClient['appAddress']
}

/** Encode a 32-byte Algorand account the way the pool circuit does */
export function ownerChainAddressField(account: { address: algosdk.Address }): bigint {
  const hex = Array.from(account.address.publicKey, (byte) => byte.toString(16).padStart(2, '0')).join('')
  return BigInt('0x' + hex) % BN254_MOD
}

/** A bigint as a 32-byte field element */
export function asField(value: bigint): Field {
  return fieldToHex(value)
}

/** Fail fast with a helpful message when LocalNet is not running */
export async function requireLocalnet(): Promise<void> {
  try {
    await localnet.algod.status().do()
  } catch (error) {
    throw new Error(
      'LocalNet is not reachable at http://localhost:4001. Start it with `algokit localnet start` before running the e2e tests.',
      { cause: error },
    )
  }
}

let prooflessVerifier: Account | undefined

/**
 * The account the proof-less tests use in the `zkVerifierTxn` slot.
 *
 * These tests exercise contract logic, not proofs, so they allowlist a plain
 * account and let it carry a hand-built note. Only a real HonkVerifier logic sig
 * makes such a note trustworthy, which is why production bootstraps allowlist
 * verifier addresses rather than accounts.
 */
export async function getProoflessVerifier(): Promise<Account> {
  // The composer funds a group's opcode-budget simulation fee from the first
  // adjustable transaction, which can be this account's verifier payment, so it
  // keeps a balance it never spends.
  prooflessVerifier ??= await localnet.generateAccount({ fund: 1_000_000n })
  return prooflessVerifier
}

let prooflessRelayer: Account | undefined

/**
 * The funded account the proof-less suites use to stage statements.
 *
 * Staging is permissionless, and its MBR payment has to be a real transfer, so a
 * stage group needs a funded sender even when the TEE verifier itself has no ALGO.
 * Successful applies refund the MBR here, so one account serves every test; the
 * balance is only spent by stages whose apply is expected to fail.
 */
export async function getProoflessRelayer(): Promise<Account> {
  prooflessRelayer ??= await localnet.generateAccount({ fund: 20_000_000n })
  return prooflessRelayer
}

export type DeployAppOptions = {
  /** ALGO sent to the app account so it can pay box MBRs */
  funding?: bigint
  /**
   * The methods the pool will accept an enclave attestation for, each with the
   * verifier-key digest it is pinned to. Defaults to `TEST_TEE_METHODS`.
   */
  methods?: TeeVerifierMethod[]
}

export async function deployApp(options: DeployAppOptions = {}): Promise<DeployedApp> {
  const funding = options.funding ?? 5_000_000n
  const methods = options.methods ?? TEST_TEE_METHODS
  const creator = await localnet.generateAccount({ fund: 10_000_000n })
  // The authorized verifier starts with no ALGO. Calls that spend pool funds use
  // the app's fee-coverage path, so the sender never needs its own balance.
  const sender = await localnet.generateAccount({ fund: 0n })
  const verifier = await getProoflessVerifier()

  const { appClient, appAddress } = await TestPrivacyPoolClient.create.bare({
    algod: localnet.algod,
    sender: creator,
    // The pool rebuilds the attested digest itself, so the verifier-key digests
    // are pinned into the app at deploy time.
    templateVariables: { ALLOWED_METHODS: poolAllowedMethods(methods) },
  })

  // The app account pays the MBR for the tree boxes and nullifier boxes.
  await localnet
    .composer()
    .addPayment({
      sender: creator,
      receiver: appAddress,
      amount: funding,
      feePercent: 1,
    })
    .execute(localnet.algod)

  return { creator, sender, verifier, appClient, appAddress }
}

export async function bootstrap(
  appClient: PrivacyPoolClient,
  creator: Account,
  teeVerifiers: AccountLike[],
  zkVerifiers?: AccountLike[],
  /** Distinct TEE attestations an apply statement needs; defaults to 1 */
  teeThreshold: number | bigint = 1,
) {
  const verifiers = zkVerifiers ?? [await getProoflessVerifier()]
  await appClient.call.bootstrap({
    sender: creator,
    args: {
      teeVerifiers: teeVerifiers.map((teeVerifier) => teeVerifier.address.toString()),
      zkVerifiers: verifiers.map((verifier) => verifier.address.toString()),
      teeThreshold: BigInt(teeThreshold),
    },
  })
}

export async function teeVerifierKeys(appClient: PrivacyPoolClient): Promise<string[]> {
  const boxes = await appClient.state.box()
  return boxes.maps.teeVerifiers.map((entry) => entry.key)
}

export async function zkVerifierKeys(appClient: PrivacyPoolClient): Promise<string[]> {
  const boxes = await appClient.state.box()
  return boxes.maps.zkVerifiers.map((entry) => entry.key)
}

/**
 * Build a zero-ALGO payment that carries an optional note and close.
 *
 * The proof-backed tests use it for the owner authorization (which only needs a
 * sender) and for the verifier stand-in (which needs a note).
 */
export async function signerPayment(
  sender: Account,
  receiver: algosdk.Address,
  options: { note?: Uint8Array; close?: boolean; fee?: bigint; amount?: bigint } = {},
): Promise<algosdk.TransactionWithSigner> {
  const suggestedParams = await localnet.algod.getTransactionParams().do()
  const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: sender.address,
    receiver,
    amount: options.amount ?? 0n,
    note: options.note,
    closeRemainderTo: options.close ? receiver : undefined,
    suggestedParams: { ...suggestedParams, flatFee: true, fee: options.fee ?? 0n },
  })
  return { txn, signer: sender.txnSigner }
}

/**
 * Build the zero-ALGO payment that authorizes a spend.
 *
 * The contract binds the owner chain address revealed by the proof to this
 * transaction's sender. ARC-4 transaction arguments are placed before the app
 * call in the group, so this payment only authorizes; the fee-coverage payment
 * that follows the app call pays the group fee.
 */
export async function authorizationPayment(
  appClient: PrivacyPoolClient,
  sender: Account,
): Promise<algosdk.TransactionWithSigner> {
  const suggestedParams = await localnet.algod.getTransactionParams().do()
  const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: sender.address,
    receiver: appClient.appAddress,
    amount: 0n,
    closeRemainderTo: appClient.appAddress,
    suggestedParams: { ...suggestedParams, flatFee: true, fee: 0n },
  })

  return { txn, signer: sender.txnSigner }
}

/**
 * Build the transaction that stands in for the proof verifier's transaction.
 *
 * A real HonkVerifier sends a zero-amount payment to itself with the proof's
 * public inputs in the note. The contract reads the pool inputs from that note
 * and requires the sender to be an allowlisted verifier.
 */
export async function verifierNoteTxn(
  verifier: Account,
  note: Uint8Array,
): Promise<algosdk.TransactionWithSigner> {
  const suggestedParams = await localnet.algod.getTransactionParams().do()
  const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: verifier.address,
    receiver: verifier.address,
    amount: 0n,
    note,
    suggestedParams: { ...suggestedParams, flatFee: true, fee: 0n },
  })

  return { txn, signer: verifier.txnSigner }
}

/**
 * The access list for a spend/withdraw apply call in the tests.
 *
 * Wraps the client helper with the test's default verifier-key digest.
 */
export function applyAccessList(params: {
  appClient: PrivacyPoolClient
  circuit: 'spend' | 'withdraw'
  publicInputs: Uint8Array
  /** The TEE verifier submitting the apply call */
  sender: AccountLike
  stager: Account
  verifierKeyDigest?: Uint8Array
  recipient?: string | algosdk.Address
  rootEpochs?: bigint[]
  currentEpoch?: bigint
}): algosdk.ResourceReference[] {
  return poolApplyAccessList({
    appId: params.appClient.appId,
    circuit: params.circuit,
    publicInputs: params.publicInputs,
    teeVerifier: params.sender,
    stager: params.stager,
    verifierKeyDigest: params.verifierKeyDigest ?? TEST_VERIFIER_KEY_DIGEST,
    recipient: params.recipient,
    appAddress: params.appClient.appAddress,
    rootEpochs: params.rootEpochs,
    currentEpoch: params.currentEpoch,
  })
}

/** The exact MBR payment a stage call needs for one pending statement */
export async function pendingMbrPayment(
  stager: Account,
  appClient: PrivacyPoolClient,
  circuit: PoolCircuit,
): Promise<algosdk.TransactionWithSigner> {
  const teeVerifierCount = (await appClient.state.global()).keys.teeVerifierCount ?? 1n
  return signerPayment(stager, appClient.appAddress, {
    amount: pendingBoxMbr(SIGNAL_COUNTS[circuit], Number(teeVerifierCount)),
  })
}

/**
 * Submit the group-1 stage call for a proof-less statement.
 *
 * The verifier transaction stands in for the grouped UltraHonk verifier, and the
 * stage call records the public inputs under the enclave digest. The stager pays
 * the pending box MBR, which the apply group refunds.
 */
export async function stageStatement(
  appClient: PrivacyPoolClient,
  circuit: PoolCircuit,
  stager: Account,
  publicInputs: Uint8Array,
  options: { verifier?: Account; feePayer?: Account } = {},
) {
  const zkVerifierTxn = await verifierNoteTxn(
    options.verifier ?? (await getProoflessVerifier()),
    publicInputs,
  )
  const mbrPayment = await pendingMbrPayment(stager, appClient, circuit)
  const payer = options.feePayer ?? stager

  const composer = localnet.composer().addPayment({
    sender: payer,
    receiver: payer.address.toString(),
    amount: 0n,
    feePercent: 1,
  })

  switch (circuit) {
    case 'deposit':
      return composer
        .addMethodCall(
          appClient.params.stageDeposit({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn, mbrPayment },
          }),
        )
        .execute(localnet.algod)
    case 'spend':
      return composer
        .addMethodCall(
          appClient.params.stageSpend({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn, mbrPayment },
          }),
        )
        .execute(localnet.algod)
    case 'withdraw':
      return composer
        .addMethodCall(
          appClient.params.stageWithdraw({
            sender: stager,
            staticFee: 0n,
            args: { zkVerifierTxn, mbrPayment },
          }),
        )
        .execute(localnet.algod)
  }
}

export async function currentEpoch(appClient: PrivacyPoolClient): Promise<bigint> {
  return (await appClient.state.keys.utxoState()).epochId
}

export async function defaultEpochs(appClient: PrivacyPoolClient, count: number): Promise<bigint[]> {
  const epoch = await currentEpoch(appClient)
  return Array.from({ length: count }, () => epoch)
}

export async function sealEpoch(
  appClient: TestPrivacyPoolClient,
  sender: Account,
  feePayer: Account,
) {
  return localnet
    .composer()
    .addMethodCall(appClient.params.sealEpoch({ sender, staticFee: 0n }))
    .addPayment({
      sender: feePayer,
      receiver: feePayer.address.toString(),
      amount: 0n,
      feePercent: 1,
    })
    .execute(localnet.algod)
}

/** The note a proof-less spend submits: its own fabricated public inputs */
export function spendNote(params: {
  utxoRoots: bigint[]
  nullifiers: bigint[]
  utxoLeaves: bigint[]
  fee: bigint
  ownerChainAddress: bigint
}): Uint8Array {
  const [firstRoot] = params.utxoRoots
  return encodePublicInputs('spend_2x2', {
    utxoRoots: [asField(params.utxoRoots[0] ?? firstRoot!), asField(params.utxoRoots[1] ?? firstRoot!)] as [
      Field,
      Field,
    ],
    nullifiers: params.nullifiers.map(asField) as [Field, Field],
    utxoLeaves: params.utxoLeaves.map(asField) as [Field, Field],
    fee: params.fee,
    ownerChainAddress: asField(params.ownerChainAddress),
  })
}

/** The note a proof-less withdrawal submits */
export function withdrawNote(params: {
  utxoRoots: bigint[]
  nullifiers: bigint[]
  utxoLeaf: bigint
  recipient: string
  withdrawAmount: bigint
  fee: bigint
  ownerChainAddress: bigint
}): Uint8Array {
  const [firstRoot] = params.utxoRoots
  return encodePublicInputs('withdraw', {
    utxoRoots: [asField(params.utxoRoots[0] ?? firstRoot!), asField(params.utxoRoots[1] ?? firstRoot!)] as [
      Field,
      Field,
    ],
    nullifiers: params.nullifiers.map(asField) as [Field, Field],
    utxoLeaf: asField(params.utxoLeaf),
    withdrawRecipient: addressLimbs(algosdk.decodeAddress(params.recipient).publicKey),
    withdrawAmount: params.withdrawAmount,
    fee: params.fee,
    ownerChainAddress: asField(params.ownerChainAddress),
  })
}

/** The note a proof-less deposit submits */
export function depositNote(params: { utxoLeaf: bigint; depositAmount: bigint }): Uint8Array {
  return encodePublicInputs('deposit', {
    utxoLeaf: asField(params.utxoLeaf),
    depositAmount: params.depositAmount,
  })
}

export async function spend(
  appClient: PrivacyPoolClient,
  sender: Account,
  params: {
    utxoRoots: bigint[]
    epochs?: bigint[]
    fee?: bigint
    nullifiers: bigint[]
    utxoLeaves: bigint[]
    ownerChainAddress?: bigint
    ownerChainAddressSigner?: Account
    verifier?: Account
    /** The permissionless group-1 stager; defaults to the shared funded relayer */
    stager?: Account
    /** The group-1 fee payer; defaults to the stager */
    stageFeePayer?: Account
  },
) {
  const utxoRoots =
    params.utxoRoots.length === 1 && params.nullifiers.length > 1
      ? Array.from({ length: params.nullifiers.length }, () => params.utxoRoots[0])
      : params.utxoRoots
  const epochs = params.epochs ?? (await defaultEpochs(appClient, params.nullifiers.length))
  const ownerChainAddress = params.ownerChainAddress ?? ownerChainAddressField(sender)
  const fee = params.fee ?? DEFAULT_POOL_FEE
  const authPayment = await authorizationPayment(appClient, params.ownerChainAddressSigner ?? sender)
  const publicInputs = spendNote({
    utxoRoots,
    nullifiers: params.nullifiers,
    utxoLeaves: params.utxoLeaves,
    fee,
    ownerChainAddress,
  })

  const stager = params.stager ?? (await getProoflessRelayer())
  await stageStatement(appClient, 'spend', stager, publicInputs, {
    verifier: params.verifier,
    feePayer: params.stageFeePayer,
  })

  const composer = localnet.composer()
  // The spend apply call carries every resource in its access list, so the
  // composer must not try to add unnamed resources of its own.
  composer.populateAppCallResources = false

  return composer
    .addMethodCall(
      appClient.params.spend({
        sender,
        // The sender may have no ALGO; the authorization payment covers the fee.
        staticFee: 0n,
        // The TEE attests to the staged statement by its digest
        note: teeAttestation(publicInputs),
        args: {
          utxoOwnerChainAddressTxn: authPayment,
          rootEpochs: epochs,
        },
        access: applyAccessList({
          appClient,
          circuit: 'spend',
          publicInputs,
          sender,
          stager,
          rootEpochs: epochs,
          currentEpoch: await currentEpoch(appClient),
        }),
      }),
    )
    .addPayment({
      sender,
      receiver: appClient.appAddress.toString(),
      amount: 0n,
      closeRemainderTo: appClient.appAddress.toString(),
      feePercent: 1,
    })
    .execute(localnet.algod)
}

export async function deposit(
  appClient: PrivacyPoolClient,
  creator: Account,
  sender: Account,
  params: {
    amount: bigint
    utxoLeaf: bigint
    paymentReceiver?: string
    verifier?: Account
    /** The permissionless group-1 stager; defaults to the shared funded relayer */
    stager?: Account
    /** The group-1 fee payer; defaults to the stager */
    stageFeePayer?: Account
  },
) {
  const publicInputs = depositNote({ utxoLeaf: params.utxoLeaf, depositAmount: params.amount })

  await stageStatement(
    appClient,
    'deposit',
    params.stager ?? (await getProoflessRelayer()),
    publicInputs,
    { verifier: params.verifier, feePayer: params.stageFeePayer },
  )

  return localnet
    .composer()
    .addPayment({
      sender: creator,
      receiver: sender.address.toString(),
      // Keep the sender above min balance for the duration of the deposit.
      amount: MIN_BALANCE + params.amount,
      feePercent: 1,
    })
    .addMethodCall(
      appClient.params.deposit({
        sender,
        staticFee: 0n,
        // The TEE attests to the staged statement by its digest
        note: teeAttestation(publicInputs),
        args: {
          payment: {
            sender,
            receiver: params.paymentReceiver ?? appClient.appAddress.toString(),
            amount: params.amount,
            staticFee: 0n,
          },
        },
      }),
    )
    .addPayment({
      sender,
      receiver: creator.address.toString(),
      amount: 0n,
      closeRemainderTo: creator.address.toString(),
      staticFee: 0n,
    })
    .execute(localnet.algod)
}

export async function withdraw(
  appClient: PrivacyPoolClient,
  sender: Account,
  params: {
    utxoRoots: bigint[]
    epochs?: bigint[]
    fee?: bigint
    nullifiers: bigint[]
    utxoLeaves: bigint[]
    recipient: string
    amount: bigint
    ownerChainAddress?: bigint
    verifier?: Account
    /** The permissionless group-1 stager; defaults to the shared funded relayer */
    stager?: Account
    /** The group-1 fee payer; defaults to the stager */
    stageFeePayer?: Account
  },
) {
  const utxoRoots =
    params.utxoRoots.length === 1 && params.nullifiers.length > 1
      ? Array.from({ length: params.nullifiers.length }, () => params.utxoRoots[0])
      : params.utxoRoots
  const epochs = params.epochs ?? (await defaultEpochs(appClient, params.nullifiers.length))
  const ownerChainAddress = params.ownerChainAddress ?? ownerChainAddressField(sender)
  const fee = params.fee ?? DEFAULT_POOL_FEE
  const utxoLeaf = params.utxoLeaves[0] ?? 0n
  const authPayment = await authorizationPayment(appClient, sender)
  const publicInputs = withdrawNote({
    utxoRoots,
    nullifiers: params.nullifiers,
    utxoLeaf,
    recipient: params.recipient,
    withdrawAmount: params.amount,
    fee,
    ownerChainAddress,
  })

  const stager = params.stager ?? (await getProoflessRelayer())
  await stageStatement(appClient, 'withdraw', stager, publicInputs, {
    verifier: params.verifier,
    feePayer: params.stageFeePayer,
  })

  const composer = localnet.composer()
  // The withdrawal apply call carries every resource in its access list, so the
  // composer must not try to add unnamed resources of its own.
  composer.populateAppCallResources = false

  return composer
    .addMethodCall(
      appClient.params.withdraw({
        sender,
        // The sender may have no ALGO; the authorization payment covers the fee.
        staticFee: 0n,
        // The TEE attests to the staged statement by its digest
        note: teeAttestation(publicInputs),
        args: {
          utxoOwnerChainAddressTxn: authPayment,
          rootEpochs: epochs,
          recipient: params.recipient,
        },
        access: applyAccessList({
          appClient,
          circuit: 'withdraw',
          publicInputs,
          sender,
          stager,
          recipient: params.recipient,
          rootEpochs: epochs,
          currentEpoch: await currentEpoch(appClient),
        }),
      }),
    )
    .addPayment({
      sender,
      receiver: appClient.appAddress.toString(),
      amount: 0n,
      closeRemainderTo: appClient.appAddress.toString(),
      feePercent: 1,
    })
    .execute(localnet.algod)
}

export async function lastRoot(appClient: PrivacyPoolClient): Promise<bigint> {
  return (await appClient.state.keys.utxoState()).lastComputedRoot
}
