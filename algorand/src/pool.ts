import algosdk from 'algosdk'
import { FIELD_ELEMENT_SIZE, encodeTeeAttestationMessage, teeAttestationDigest } from './tee-verifier'

/** The pool circuit names an access list can be built for */
export type ApplyCircuit = 'spend' | 'withdraw'

/** The box keys the pool's note tree uses (`utxoTree()` in `privacy_pool.algo.ts`) */
const TREE_BOX_KEYS = ['us', 'uc', 'uz'] as const

/** An 8-byte big-endian uint64, for an epoch-box key */
function uint64Bytes(value: bigint): Uint8Array {
  const bytes = new Uint8Array(8)
  new DataView(bytes.buffer).setBigUint64(0, value, false)
  return bytes
}

/** A box reference in the AVM access list */
function boxReference(appId: bigint, name: Uint8Array): algosdk.ResourceReference {
  return { box: { appIndex: appId, name } }
}

/**
 * The AVM access list for a pool `spend` or `withdraw` apply call.
 *
 * Those apply calls touch the authorized-verifier box, the pending box, two
 * nullifier boxes and the tree's three boxes, plus the stager and recipient
 * accounts. A sealed epoch adds an epoch box. That exceeds the legacy limit of
 * eight accounts, apps, assets and boxes per app call, so the call uses the AVM
 * access list (up to 16 entries).
 *
 * The access list is mutually exclusive with the legacy reference arrays. A
 * composer building one of these calls must therefore list every resource here
 * and set `populateAppCallResources = false`; otherwise it will try to add a
 * box to an access-list transaction and fail.
 *
 * `verifierKeyDigest` is the `sha256(verifier.pkv)` the pool pins to the circuit;
 * it names the pending box because the box key is the digest the enclave signs.
 */
export function poolApplyAccessList(params: {
  /** The `PrivacyPool` application id */
  appId: bigint | number
  circuit: ApplyCircuit
  /** The staged statement's public inputs */
  publicInputs: Uint8Array
  /** The TEE verifier submitting the apply call */
  teeVerifier: { address: algosdk.Address }
  /** The account that staged the statement and receives the MBR refund */
  stager: { address: algosdk.Address }
  /** `sha256` of the ProveKit verifier key pinned to this circuit */
  verifierKeyDigest: Uint8Array
  /** The withdrawal recipient */
  recipient?: string | algosdk.Address
  /** The pool's app address, so a payout to the pool itself is not listed twice */
  appAddress?: string | algosdk.Address
  /** The input roots' epochs, so their epoch boxes are available */
  rootEpochs?: bigint[]
  /** The tree's current epoch, whose box an automatic rotation may create */
  currentEpoch?: bigint
}): algosdk.ResourceReference[] {
  const {
    appId,
    circuit,
    publicInputs,
    teeVerifier,
    stager,
    verifierKeyDigest,
    recipient,
    appAddress,
    rootEpochs = [],
    currentEpoch,
  } = params

  if (circuit === 'withdraw' && recipient === undefined) {
    throw new Error('a withdrawal access list needs its recipient')
  }

  const digest = teeAttestationDigest(encodeTeeAttestationMessage({ verifierKeyDigest, publicInputs }))
  const poolAppId = BigInt(appId)
  const resources: algosdk.ResourceReference[] = []

  // `assertTeeVerifier` reads the authorized-verifier box for the apply caller.
  resources.push(boxReference(poolAppId, new Uint8Array([0x74, ...teeVerifier.address.publicKey])))
  // The pending statement the apply call consumes.
  resources.push(boxReference(poolAppId, new Uint8Array([0x70, ...digest])))

  // The two nullifier boxes are public inputs 2 and 3.
  for (const index of [2, 3]) {
    resources.push(
      boxReference(
        poolAppId,
        new Uint8Array([
          0x6e,
          ...publicInputs.subarray(index * FIELD_ELEMENT_SIZE, (index + 1) * FIELD_ELEMENT_SIZE),
        ]),
      ),
    )
  }

  // The tree's state, root cache and zero-hash boxes.
  for (const key of TREE_BOX_KEYS) {
    resources.push(boxReference(poolAppId, new TextEncoder().encode(key)))
  }

  // Roots from a sealed epoch are checked against that epoch's box. The current
  // epoch's box is also listed because reaching the end of the tree rotates and
  // creates it.
  const epochs = currentEpoch === undefined ? rootEpochs : [...rootEpochs, currentEpoch]
  const seenEpochs = new Set<string>()
  for (const epoch of epochs) {
    const epochBoxKey = epoch / 32n
    const id = epochBoxKey.toString()
    if (seenEpochs.has(id)) continue
    seenEpochs.add(id)
    resources.push(
      boxReference(poolAppId, new Uint8Array([0x75, 0x65, ...uint64Bytes(epochBoxKey)])),
    )
  }

  const seenAccounts = new Set<string>()
  const addAccount = (account: string | algosdk.Address) => {
    const id = account.toString()
    if (seenAccounts.has(id)) return
    seenAccounts.add(id)
    resources.push({ address: account })
  }

  addAccount(stager.address)
  if (
    recipient !== undefined &&
    (appAddress === undefined ||
      !algosdk.decodeAddress(appAddress.toString()).equals(algosdk.decodeAddress(recipient.toString())))
  ) {
    addAccount(recipient)
  }

  return resources
}
