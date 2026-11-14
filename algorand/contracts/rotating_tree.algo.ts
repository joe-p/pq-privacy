import {
  assert,
  Box,
  BoxMap,
  clone,
  ensureBudget,
  FixedArray,
  Global,
  op,
  uint64,
} from "@algorandfoundation/algorand-typescript";
import { Uint256 } from "@algorandfoundation/algorand-typescript/arc4";

/** Depth of the Merkle tree. Leaves occupy the 2^TREE_DEPTH indices. */
export const TREE_DEPTH = 20;

/** Number of recent roots remembered for the current, unsealed epoch. */
export const ROOT_CACHE_SIZE = 50;

/** Number of sealed epoch roots stored in one epoch box. */
export const EPOCHS_PER_BOX = 32;

/**
 * Budget cost of one `poseidonBn254Hash` call: 7 for the opcode plus 350 per
 * 32-byte block of input, so a two-block compression costs 707.
 */
export const TREE_HASH_COST: uint64 = 707;

/**
 * The mutable state of one tree, stored in that tree's state box.
 *
 * The tree keeps this in its own box rather than in global state. Global state
 * would pin the layout into the hosting contract's schema, which the AVM fixes
 * when the app is created, so a hosting contract could only ever drive the tree
 * shapes it declared up front. Keeping it in a box keeps the tree logic free of
 * any declared storage: the host decides where each tree lives by handing it a
 * `TreeKeys`, and every tree carries its own indices.
 *
 * Field order is the box encoding order; off-chain readers decode with it.
 */
export type TreeState = {
  treeIndex: uint64;
  rootCounter: uint64;
  epochId: uint64;
  lastComputedRoot: Uint256;
  subtree: FixedArray<Uint256, typeof TREE_DEPTH>;
};

/**
 * The storage locations of one tree: everything a call needs to address it.
 *
 * `state` holds the mutable `TreeState`, `rootCache` the recent roots of the
 * current epoch, `zeroHashes` the precomputed empty subtree hashes, and
 * `epochBoxes` the prefix of the per-epoch sealed-root boxes.
 */
export type TreeKeys = {
  state: string;
  rootCache: string;
  zeroHashes: string;
  epochBoxes: string;
};

/**
 * The node hash: AVM `BN254t2`, which is gnark's Poseidon2 width-2 permutation
 * (6 full + 50 partial rounds) in Merkle-Damgard mode. Because the AVM consumes
 * one 32-byte block per compression, a 64-byte input performs two compression
 * steps starting from the zero IV. `circuit/pool/src/avm_poseidon2.nr`
 * replicates this construction exactly; it is not the same as Noir's
 * t3([left, right, 0]) sponge permutation.
 */
export function poseidonBn254Hash(left: Uint256, right: Uint256): Uint256 {
  return new Uint256(
    op.poseidon2(
      op.Poseidon2Configurations.BN254t2,
      left.bytes.concat(right.bytes),
    ),
  );
}

function stateOf(keys: TreeKeys) {
  return Box<TreeState>({ key: keys.state });
}

function rootCacheOf(keys: TreeKeys) {
  return Box<FixedArray<Uint256, typeof ROOT_CACHE_SIZE>>({
    key: keys.rootCache,
  });
}

function zeroHashesOf(keys: TreeKeys) {
  return Box<FixedArray<Uint256, typeof TREE_DEPTH>>({ key: keys.zeroHashes });
}

function epochBoxesOf(keys: TreeKeys) {
  return BoxMap<uint64, FixedArray<Uint256, typeof EPOCHS_PER_BOX>>({
    keyPrefix: keys.epochBoxes,
  });
}

/** Whether a tree has already been bootstrapped at `keys`. */
export function hasTree(keys: TreeKeys): boolean {
  return stateOf(keys).exists;
}

/**
 * Create the tree's storage and seed it with a single empty-tree root.
 *
 * The hosting contract is responsible for the MBR of the boxes this creates,
 * which `reservedValue` keeps honest: the boxes above must be funded by value
 * the app has beyond it, not out of value the app is holding for someone else
 * (e.g. a pool's outstanding note liability).
 */
export function bootstrapTree(keys: TreeKeys, reservedValue: uint64): void {
  assert(!hasTree(keys), "tree already bootstrapped");
  ensureBudget(TREE_HASH_COST * (TREE_DEPTH + 1));
  const tree = new FixedArray<Uint256, typeof TREE_DEPTH>();

  tree[0] = new Uint256(0);

  for (let i: uint64 = 1; i < TREE_DEPTH; i++) {
    tree[i] = poseidonBn254Hash(tree[i - 1], tree[i - 1]);
  }

  // tree[TREE_DEPTH - 1] is the root of a 2^19-leaf tree. A full depth-20
  // tree needs one more hash above it.
  const emptyRoot = poseidonBn254Hash(
    tree[TREE_DEPTH - 1],
    tree[TREE_DEPTH - 1],
  );

  zeroHashesOf(keys).create();
  zeroHashesOf(keys).value = clone(tree);
  rootCacheOf(keys).create();
  stateOf(keys).create();

  assert(
    Global.currentApplicationAddress.balance >=
      Global.currentApplicationAddress.minBalance + reservedValue,
    "Tree storage must be funded separately from deposits",
  );

  // The empty root is the first entry of the recent-root cache.
  rootCacheOf(keys).value[0] = emptyRoot;
  stateOf(keys).value = {
    treeIndex: 0,
    rootCounter: 1,
    epochId: 0,
    lastComputedRoot: emptyRoot,
    subtree: clone(tree),
  };
}

/**
 * Append a leaf and rotate to a fresh epoch if the current tree is full.
 *
 * `reservedValue` is value the app account must keep beyond its minimum
 * balance, e.g. the outstanding note liability of a pool. Rotation grows the
 * minimum balance by creating a new epoch box, and that growth must be funded
 * from elsewhere: silently taking it out of `reservedValue` would lock funds
 * backing live notes.
 */
export function addLeaf(
  keys: TreeKeys,
  leafHash: Uint256,
  reservedValue: uint64,
): void {
  // Some extra budget needed for the loop logic opcodes. Rotation adds one
  // more hash for the new epoch's depth-20 empty root.
  ensureBudget(TREE_HASH_COST * (TREE_DEPTH + 1) + 700 * 2);

  let state = clone(stateOf(keys).value);

  if (!(state.treeIndex < 2 ** TREE_DEPTH)) {
    // tree is full — seal current epoch and rotate to a fresh tree
    sealAndRotate(keys, reservedValue);
    // refresh local state after rotation
    state = clone(stateOf(keys).value);
  }

  let index = state.treeIndex;
  state.treeIndex = index + 1;
  let currentHash = leafHash;
  let left: Uint256;
  let right: Uint256;
  const zeroHashes = clone(zeroHashesOf(keys).value);

  for (let i: uint64 = 0; i < TREE_DEPTH; i++) {
    if ((index & 1) === 0) {
      state.subtree[i] = currentHash;
      left = currentHash;
      right = zeroHashes[i];
    } else {
      left = state.subtree[i];
      right = currentHash;
    }

    currentHash = poseidonBn254Hash(left, right);

    index >>= 1;
  }

  state.lastComputedRoot = currentHash;

  rootCacheOf(keys).value[state.rootCounter % ROOT_CACHE_SIZE] = currentHash;
  state.rootCounter += 1;
  stateOf(keys).value = clone(state);
}

/**
 * Seal the current full (or partial) tree as an epoch and reset to a new tree.
 *
 * See `addLeaf` for `reservedValue`.
 */
export function sealAndRotate(keys: TreeKeys, reservedValue: uint64): void {
  // One extra hash is needed for the depth-20 empty root of the new epoch.
  ensureBudget(TREE_HASH_COST);

  const state = clone(stateOf(keys).value);

  // Optional: require at least one leaf in the epoch
  assert(state.treeIndex > 0, "nothing to seal");

  const epoch = state.epochId;
  const epochBoxKey: uint64 = epoch / EPOCHS_PER_BOX;
  const index: uint64 = epoch % EPOCHS_PER_BOX;

  const epochBox = epochBoxesOf(keys)(epochBoxKey);
  epochBox.create();

  // Creating a new epoch box increases the app's minimum balance. Require
  // that increase to be covered by funds which are not backing outstanding
  // notes, otherwise sealing would silently lock deposit principal.
  assert(
    Global.currentApplicationAddress.balance >=
      Global.currentApplicationAddress.minBalance + reservedValue,
    "Epoch storage must be funded separately from deposits",
  );

  epochBox.value[index] = state.lastComputedRoot;

  const zeros = clone(zeroHashesOf(keys).value);
  const emptyRoot = poseidonBn254Hash(
    zeros[TREE_DEPTH - 1],
    zeros[TREE_DEPTH - 1],
  );

  // Reset the recent root cache and seed it with the new epoch's empty root.
  rootCacheOf(keys).delete();
  rootCacheOf(keys).create();
  rootCacheOf(keys).value[0] = emptyRoot;

  // Prepare next epoch: reset the tree state
  state.epochId = epoch + 1;
  state.treeIndex = 0;
  state.rootCounter = 1;
  state.subtree = clone(zeros);
  state.lastComputedRoot = emptyRoot;
  stateOf(keys).value = clone(state);
}

/** Whether `root` is one of the recent roots of the current, unsealed epoch. */
export function isValidRoot(keys: TreeKeys, root: Uint256): boolean {
  ensureBudget(700); // TODO: Determine budget needed here
  for (const validRoot of rootCacheOf(keys).value) {
    if (root === validRoot) {
      return true;
    }
  }

  return false;
}

/**
 * Validate a root against the epoch it was produced in. Roots from the current
 * (unsealed) epoch are in the recent-root cache; roots from older epochs are
 * authenticated by the sealed epoch box that stores that epoch's final root.
 */
export function isValidRootForEpoch(
  keys: TreeKeys,
  epoch: uint64,
  root: Uint256,
): boolean {
  // Both branches below read storage: the sealed path decodes the tree state
  // (for the current epoch) and then the epoch box. Buy that up front so a
  // caller that is already near its base budget can still validate a root.
  ensureBudget(1500);
  const currentEpoch = stateOf(keys).value.epochId;
  if (epoch === currentEpoch) {
    return isValidRoot(keys, root);
  }

  return epoch < currentEpoch && isValidSealedRoot(keys, epoch, root);
}

/** Validate a sealed epoch final root by epoch ID. */
export function isValidSealedRoot(
  keys: TreeKeys,
  epoch: uint64,
  root: Uint256,
): boolean {
  const epochBoxId: uint64 = epoch / EPOCHS_PER_BOX;
  const index: uint64 = epoch % EPOCHS_PER_BOX;
  const epochBox = epochBoxesOf(keys)(epochBoxId);
  if (!epochBox.exists) {
    return false;
  }

  return epochBox.value[index] === root;
}
