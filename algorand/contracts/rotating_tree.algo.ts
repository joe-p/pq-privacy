import {
  assert,
  Box,
  clone,
  Contract,
  FixedArray,
  Global,
  GlobalState,
  op,
  uint64,
  ensureBudget,
  BoxMap,
  err,
  contract,
} from "@algorandfoundation/algorand-typescript";
import { Uint256 } from "@algorandfoundation/algorand-typescript/arc4";

const TREE_DEPTH = 20;

const ROOT_CACHE_SIZE = 50;

const EPOCHS_PER_BOX = 32;

export class RotatingMerkleTree extends Contract {
  rootCache = Box<FixedArray<Uint256, typeof ROOT_CACHE_SIZE>>({ key: "r" });

  rootCounter = GlobalState<uint64>({ key: "c" });

  subtree = Box<FixedArray<Uint256, typeof TREE_DEPTH>>({ key: "t" });

  treeIndex = GlobalState<uint64>({ key: "i" });

  zeroHashes = Box<FixedArray<Uint256, typeof TREE_DEPTH>>({ key: "z" });

  // Track epochs and cache the last computed root for sealing
  epochId = GlobalState<uint64>({ key: "e" });
  lastComputedRoot = GlobalState<Uint256>({ key: "lr" });

  // Total value of notes that have been deposited but not yet spent or
  // withdrawn. This is tracked separately from the app account balance so
  // storage growth can never consume funds backing outstanding notes.
  poolLiability = GlobalState<uint64>({ key: "pl" });

  epochBoxes = BoxMap<uint64, FixedArray<Uint256, typeof EPOCHS_PER_BOX>>({
    keyPrefix: "e",
  });

  protected hash(_left: Uint256, _right: Uint256): Uint256 {
    err("hash not implemented!");
  }
  protected hashCost(): uint64 {
    err("hashCost not implemented!");
  }

  protected bootstrap(): void {
    ensureBudget(this.hashCost() * (TREE_DEPTH + 1));
    const tree = new FixedArray<Uint256, typeof TREE_DEPTH>();

    tree[0] = new Uint256(0);

    for (let i: uint64 = 1; i < TREE_DEPTH; i++) {
      tree[i] = this.hash(tree[i - 1], tree[i - 1]);
    }

    // tree[TREE_DEPTH - 1] is the root of a 2^19-leaf tree. A full depth-20
    // tree needs one more hash above it.
    const emptyRoot = this.hash(
      tree[TREE_DEPTH - 1],
      tree[TREE_DEPTH - 1],
    );

    this.rootCounter.value = 0;
    this.treeIndex.value = 0;
    this.rootCache.create();
    this.zeroHashes.value = clone(tree);
    this.subtree.value = clone(tree);
    this.epochId.value = 0;
    this.lastComputedRoot.value = emptyRoot;
    this.poolLiability.value = 0;
    this.addRoot(emptyRoot);
  }

  protected addLeaf(leafHash: Uint256): void {
    // Some extra budget needed for the loop logic opcodes. Rotation adds one
    // more hash for the new epoch's depth-20 empty root.
    ensureBudget(this.hashCost() * (TREE_DEPTH + 1) + 700 * 2);

    let index = this.treeIndex.value;

    if (!(index < 2 ** TREE_DEPTH)) {
      // tree is full — seal current epoch and rotate to a fresh tree
      this.sealAndRotate();
      // refresh local index after rotation
      index = this.treeIndex.value;
    }

    this.treeIndex.value += 1;
    let currentHash = leafHash;
    let left: Uint256;
    let right: Uint256;
    let subtree = clone(this.subtree.value);
    const zeroHashes = clone(this.zeroHashes.value);

    for (let i: uint64 = 0; i < TREE_DEPTH; i++) {
      if ((index & 1) === 0) {
        subtree[i] = currentHash;
        left = currentHash;
        right = zeroHashes[i];
      } else {
        left = subtree[i];
        right = currentHash;
      }

      currentHash = this.hash(left, right);

      index >>= 1;
    }

    this.subtree.value = clone(subtree);
    this.lastComputedRoot.value = currentHash;
    this.addRoot(currentHash);
  }

  // Seal the current full (or partial) tree as an epoch and reset to a new tree
  protected sealAndRotate(): void {
    // One extra hash is needed for the depth-20 empty root of the new epoch.
    ensureBudget(this.hashCost());

    // Optional: require at least one leaf in the epoch
    assert(this.treeIndex.value > 0, "nothing to seal");

    const epoch = this.epochId.value;
    const epochBoxKey: uint64 = epoch / EPOCHS_PER_BOX;
    const index: uint64 = epoch % EPOCHS_PER_BOX;

    const epochBox = this.epochBoxes(epochBoxKey);
    epochBox.create();

    // Creating a new epoch box increases the app's minimum balance. Require
    // that increase to be covered by funds which are not backing outstanding
    // notes, otherwise sealing would silently lock deposit principal.
    assert(
      Global.currentApplicationAddress.balance >=
        Global.currentApplicationAddress.minBalance + this.poolLiability.value,
      "Epoch storage must be funded separately from deposits",
    );

    epochBox.value[index] = this.lastComputedRoot.value;

    // Prepare next epoch: reset tree state
    this.epochId.value = epoch + 1;
    this.treeIndex.value = 0;
    const zeros = clone(this.zeroHashes.value);
    this.subtree.value = clone(zeros);

    // Reset recent root cache and seed with empty root
    this.rootCounter.value = 0;

    // Optionally clear existing cache by recreating
    this.rootCache.delete();
    this.rootCache.create();
    const emptyRoot = this.hash(
      zeros[TREE_DEPTH - 1],
      zeros[TREE_DEPTH - 1],
    );
    this.lastComputedRoot.value = emptyRoot;
    this.addRoot(emptyRoot);
  }

  protected isValidRoot(root: Uint256): boolean {
    ensureBudget(700); // TODO: Determine budget needed here
    for (const validRoot of this.rootCache.value) {
      if (root === validRoot) {
        return true;
      }
    }

    return false;
  }

  // Validate a root against the epoch it was produced in. Roots from the
  // current (unsealed) epoch are in the recent-root cache; roots from older
  // epochs are authenticated by the sealed epoch box that stores that epoch's
  // final root.
  protected isValidRootForEpoch(epoch: uint64, root: Uint256): boolean {
    const currentEpoch = this.epochId.value;
    if (epoch === currentEpoch) {
      return this.isValidRoot(root);
    }

    return epoch < currentEpoch && this.isValidSealedRoot(epoch, root);
  }

  // Validate a sealed epoch final root by epochId
  protected isValidSealedRoot(epochId: uint64, root: Uint256): boolean {
    const epochBoxId: uint64 = epochId / EPOCHS_PER_BOX;
    const index: uint64 = epochId % EPOCHS_PER_BOX;
    const epochBox = this.epochBoxes(epochBoxId);
    if (!epochBox.exists) {
      return false;
    }

    return epochBox.value[index] === root;
  }

  protected addRoot(rootHash: Uint256): void {
    const index: uint64 = this.rootCounter.value % ROOT_CACHE_SIZE;
    this.rootCache.value[index] = rootHash;

    this.rootCounter.value += 1;
  }
}

@contract({ avmVersion: 13 })
export class PoseidonBn254RotatingTree extends RotatingMerkleTree {
  protected hashCost(): uint64 {
    // Cost: BN254t2=7 + 350 per 32 bytes of A; BLS12_381t2=7 + 350 per 32 bytes of A
    return 707;
  }

  protected hash(left: Uint256, right: Uint256): Uint256 {
    // AVM BN254t2 is gnark's Poseidon2 width-2 permutation (6 full + 50
    // partial rounds) in Merkle-Damgard mode. Because the AVM consumes one
    // 32-byte block per compression, a 64-byte input performs two compression
    // steps starting from the zero IV. `circuit/spend/src/avm_poseidon2.nr`
    // replicates this construction exactly; it is not the same as Noir's
    // t3([left, right, 0]) sponge permutation.
    return new Uint256(
      op.poseidon2(
        op.Poseidon2Configurations.BN254t2,
        left.bytes.concat(right.bytes),
      ),
    );
  }
}
