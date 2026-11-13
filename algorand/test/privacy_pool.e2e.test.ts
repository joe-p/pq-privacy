import algosdk from "algosdk";
import { beforeAll, describe, expect, it } from "vitest";
import { Localnet } from "@algosdk/future";
import { PrivacyPoolClient } from "../generated/PrivacyPoolClient";

const localnet = new Localnet();
const MIN_BALANCE = 100_000n;
const BN254_MOD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Encode a 32-byte Algorand account the way the pool circuit does. */
function ownerChainAddressField(account: { address: algosdk.Address }): bigint {
  const hex = Array.from(account.address.publicKey, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return BigInt("0x" + hex) % BN254_MOD;
}

beforeAll(async () => {
  try {
    await localnet.algod.status().do();
  } catch (error) {
    throw new Error(
      "LocalNet is not reachable at http://localhost:4001. Start it with `algokit localnet start` before running the e2e tests.",
      { cause: error },
    );
  }
});

type DeployedApp = {
  creator: Awaited<ReturnType<typeof localnet.generateAccount>>;
  sender: Awaited<ReturnType<typeof localnet.generateAccount>>;
  appClient: PrivacyPoolClient;
  appAddress: PrivacyPoolClient["appAddress"];
};

async function deployApp(funding = 5_000_000n): Promise<DeployedApp> {
  const creator = await localnet.generateAccount({ fund: 10_000_000n });
  // The authorized sender starts with no ALGO. Calls that spend pool funds use
  // the app's fee-coverage path, so the sender never needs its own balance.
  const sender = await localnet.generateAccount({ fund: 0n });

  const { appClient, appAddress } = await PrivacyPoolClient.create.bare({
    algod: localnet.algod,
    sender: creator,
  });

  // The app account pays the MBR for the tree boxes and nullifier boxes.
  await localnet
    .composer()
    .addPayment({
      sender: creator,
      receiver: appAddress,
      amount: funding,
      feePercent: 1,
    })
    .execute(localnet.algod);

  return { creator, sender, appClient, appAddress };
}

async function bootstrap(
  appClient: PrivacyPoolClient,
  creator: DeployedApp["creator"],
  teeSenders: DeployedApp["sender"][],
) {
  await appClient.call.bootstrap({
    sender: creator,
    args: {
      teeSenders: teeSenders.map((teeSender) => teeSender.address.toString()),
    },
  });
}

async function senderKeys(appClient: PrivacyPoolClient): Promise<string[]> {
  const boxes = await appClient.state.box();
  return boxes.maps.teeSenders.map((entry) => entry.key);
}

/**
 * Build the zero-ALGO payment that authorizes a spend.
 *
 * The contract binds the owner chain address revealed by the spend proof to
 * this transaction's sender. ARC-4 transaction arguments are placed before the
 * app call in the group, so this payment only authorizes; the fee-coverage
 * payment that follows the app call pays the group fee.
 */
async function authorizationPayment(
  appClient: PrivacyPoolClient,
  sender: DeployedApp["sender"],
): Promise<algosdk.TransactionWithSigner> {
  const suggestedParams = await localnet.algod.getTransactionParams().do();
  const txn = algosdk.makePaymentTxnWithSuggestedParamsFromObject({
    sender: sender.address,
    receiver: appClient.appAddress,
    amount: 0n,
    closeRemainderTo: appClient.appAddress,
    suggestedParams: { ...suggestedParams, flatFee: true, fee: 0n },
  });

  return { txn, signer: sender.txnSigner };
}

async function rotateTeeSender(
  appClient: PrivacyPoolClient,
  sender: DeployedApp["sender"],
  newTeeSender: DeployedApp["sender"],
  feePayer?: DeployedApp["creator"],
) {
  if (!feePayer) {
    return appClient.call.rotateTeeSender({
      sender,
      args: { newTeeSender: newTeeSender.address.toString() },
    });
  }

  return localnet
    .composer()
    .addMethodCall(
      appClient.params.rotateTeeSender({
        sender,
        staticFee: 0n,
        args: { newTeeSender: newTeeSender.address.toString() },
      }),
    )
    .addPayment({
      sender: feePayer,
      receiver: feePayer.address.toString(),
      amount: 0n,
      feePercent: 1,
    })
    .execute(localnet.algod);
}

async function currentEpoch(appClient: PrivacyPoolClient): Promise<bigint> {
  const state = await appClient.state.global();
  return state.keys.epochId ?? 0n;
}

async function defaultEpochs(
  appClient: PrivacyPoolClient,
  count: number,
): Promise<bigint[]> {
  const epoch = await currentEpoch(appClient);
  return Array.from({ length: count }, () => epoch);
}

async function sealEpoch(
  appClient: PrivacyPoolClient,
  sender: DeployedApp["sender"],
  feePayer: DeployedApp["creator"],
) {
  return localnet
    .composer()
    .addMethodCall(
      appClient.params.sealEpoch({
        sender,
        staticFee: 0n,
      }),
    )
    .addPayment({
      sender: feePayer,
      receiver: feePayer.address.toString(),
      amount: 0n,
      feePercent: 1,
    })
    .execute(localnet.algod);
}

async function spend(
  appClient: PrivacyPoolClient,
  sender: DeployedApp["creator"],
  params: {
    utxoRoots: bigint[];
    epochs?: bigint[];
    fee?: bigint;
    nullifiers: bigint[];
    utxoLeaves: bigint[];
    ownerChainAddress?: bigint;
    ownerChainAddressSigner?: DeployedApp["sender"];
  },
) {
  const utxoRoots =
    params.utxoRoots.length === 1 && params.nullifiers.length > 1
      ? Array.from(
          { length: params.nullifiers.length },
          () => params.utxoRoots[0],
        )
      : params.utxoRoots;
  const epochs =
    params.epochs ?? (await defaultEpochs(appClient, params.nullifiers.length));
  const ownerChainAddress =
    params.ownerChainAddress ?? ownerChainAddressField(sender);
  const authPayment = await authorizationPayment(
    appClient,
    params.ownerChainAddressSigner ?? sender,
  );

  return localnet
    .composer()
    .addMethodCall(
      appClient.params.spend({
        sender,
        // The sender may have no ALGO; the authorization payment covers the fee.
        staticFee: 0n,
        args: {
          utxoRoots,
          rootEpochs: epochs,
          poolFee: params.fee ?? 200_000n,
          nullifiers: params.nullifiers,
          utxoLeaves: params.utxoLeaves,
          utxoOwnerChainAddress: ownerChainAddress,
          utxoOwnerChainAddressTxn: authPayment,
        },
      }),
    )
    .addPayment({
      sender,
      receiver: appClient.appAddress.toString(),
      amount: 0n,
      closeRemainderTo: appClient.appAddress.toString(),
      feePercent: 1,
    })
    .execute(localnet.algod);
}

async function deposit(
  appClient: PrivacyPoolClient,
  creator: DeployedApp["creator"],
  sender: DeployedApp["sender"],
  params: {
    amount: bigint;
    utxoLeaf: bigint;
    paymentReceiver?: string;
  },
) {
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
        args: {
          payment: {
            sender,
            receiver: params.paymentReceiver ?? appClient.appAddress.toString(),
            amount: params.amount,
            staticFee: 0n,
          },
          utxoLeaf: params.utxoLeaf,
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
    .execute(localnet.algod);
}

async function withdraw(
  appClient: PrivacyPoolClient,
  sender: DeployedApp["creator"],
  params: {
    utxoRoots: bigint[];
    epochs?: bigint[];
    fee?: bigint;
    nullifiers: bigint[];
    utxoLeaves: bigint[];
    recipient: string;
    amount: bigint;
    ownerChainAddress?: bigint;
  },
) {
  const utxoRoots =
    params.utxoRoots.length === 1 && params.nullifiers.length > 1
      ? Array.from(
          { length: params.nullifiers.length },
          () => params.utxoRoots[0],
        )
      : params.utxoRoots;
  const epochs =
    params.epochs ?? (await defaultEpochs(appClient, params.nullifiers.length));
  const ownerChainAddress =
    params.ownerChainAddress ?? ownerChainAddressField(sender);
  const authPayment = await authorizationPayment(appClient, sender);

  return localnet
    .composer()
    .addMethodCall(
      appClient.params.withdraw({
        sender,
        // The sender may have no ALGO; the authorization payment covers the fee.
        staticFee: 0n,
        args: {
          utxoRoots,
          rootEpochs: epochs,
          poolFee: params.fee ?? 200_000n,
          nullifiers: params.nullifiers,
          utxoLeaves: params.utxoLeaves,
          utxoOwnerChainAddress: ownerChainAddress,
          utxoOwnerChainAddressTxn: authPayment,
          recipient: params.recipient,
          withdrawAmount: params.amount,
        },
      }),
    )
    .addPayment({
      sender,
      receiver: appClient.appAddress.toString(),
      amount: 0n,
      closeRemainderTo: appClient.appAddress.toString(),
      feePercent: 1,
    })
    .execute(localnet.algod);
}

async function lastRoot(appClient: PrivacyPoolClient): Promise<bigint> {
  return appClient.state.keys.lastComputedRoot();
}

describe("PrivacyPool e2e", () => {
  it("bootstraps the tree and seeds the empty root", async () => {
    const { appClient, creator, sender } = await deployApp();

    await bootstrap(appClient, creator, [sender]);

    const state = await appClient.state.global();
    expect(state.keys.treeIndex).toBe(0n);
    expect(state.keys.epochId).toBe(0n);
    expect(state.keys.rootCounter).toBe(1n);

    const emptyRoot = await lastRoot(appClient);
    expect(emptyRoot).not.toBe(0n);

    // Fund the spend fee with a real note, then spend against the empty root
    // that is still present in the recent-root cache.
    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });

    // The empty root must be spendable immediately after bootstrap.
    await spend(appClient, sender, {
      utxoRoots: [emptyRoot],
      nullifiers: [1n, 2n],
      utxoLeaves: [3n, 4n],
    });

    const after = await appClient.state.global();
    expect(after.keys.treeIndex).toBe(3n);
    expect(after.keys.poolLiability).toBe(0n);
    expect(await lastRoot(appClient)).not.toBe(emptyRoot);

    // The app covered the group fee, so the zero-balance sender is still empty.
    expect(
      (await localnet.algod.accountInformation(sender.address.toString()).do())
        .amount,
    ).toBe(0n);
  });

  it("keeps the empty root unchanged when appending a zero leaf", async () => {
    const { appClient, creator, sender } = await deployApp();

    await bootstrap(appClient, creator, [sender]);
    const emptyRoot = await lastRoot(appClient);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });
    await spend(appClient, sender, {
      utxoRoots: [emptyRoot],
      nullifiers: [5n],
      utxoLeaves: [0n],
    });

    const state = await appClient.state.global();
    expect(state.keys.treeIndex).toBe(2n);
    expect(state.keys.poolLiability).toBe(0n);
    expect(await lastRoot(appClient)).toBe(emptyRoot);
  });

  it("rejects bootstrapping an already initialized tree", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(bootstrap(appClient, creator, [sender])).rejects.toThrow(
      /Merkle tree already initialized/,
    );
  });

  it("rejects bootstrapping from an account other than the creator", async () => {
    const { appClient, sender } = await deployApp();
    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(bootstrap(appClient, other, [sender])).rejects.toThrow(
      /must be bootstrapped by creator/,
    );
  });

  it("authorizes every sender supplied at bootstrap", async () => {
    const { appClient, creator, sender } = await deployApp();
    const secondSender = await localnet.generateAccount({ fund: 0n });
    await bootstrap(appClient, creator, [sender, secondSender]);

    expect(await senderKeys(appClient)).toEqual(
      expect.arrayContaining([
        sender.address.toString(),
        secondSender.address.toString(),
      ]),
    );

    await deposit(appClient, creator, secondSender, {
      amount: 100_000n,
      utxoLeaf: 15n,
    });
    expect((await appClient.state.global()).keys.treeIndex).toBe(1n);
  });

  it("records nullifiers and appends output leaves", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const emptyRoot = await lastRoot(appClient);
    const nullifiers = [11n, 12n];
    const utxoLeaves = [13n, 14n];

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });
    await spend(appClient, sender, {
      utxoRoots: [emptyRoot],
      nullifiers,
      utxoLeaves,
    });

    const global = await appClient.state.global();
    expect(global.keys.treeIndex).toBe(3n);
    expect(global.keys.rootCounter).toBe(4n);
    expect(global.keys.poolLiability).toBe(0n);
    expect(await lastRoot(appClient)).not.toBe(emptyRoot);

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([...nullifiers]));
  });

  it("rejects a nullifier that has already been spent", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const nullifiers = [21n, 22n];
    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers,
      utxoLeaves: [23n, 24n],
    });

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers,
        utxoLeaves: [25n, 26n],
      }),
    ).rejects.toThrow(/Nullifier already exists/);
  });

  it("rejects a root that is not in the recent-root cache", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [123_456_789n],
        nullifiers: [31n, 32n],
        utxoLeaves: [33n, 34n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("accepts a sealed epoch root after rotation", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 201n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);

    await sealEpoch(appClient, sender, creator);

    const afterSeal = await appClient.state.global();
    expect(afterSeal.keys.epochId).toBe(sealedEpoch + 1n);
    expect(afterSeal.keys.treeIndex).toBe(0n);

    // Rotation clears the recent-root cache, so this root can only be accepted
    // through the sealed epoch box.
    const boxes = await appClient.state.box();
    expect(boxes.keys.rootCache).not.toContain(sealedRoot);

    await spend(appClient, sender, {
      utxoRoots: [sealedRoot],
      epochs: [sealedEpoch],
      nullifiers: [202n],
      utxoLeaves: [203n],
    });

    const stored = await appClient.state.box();
    const storedNullifiers = stored.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([202n]));
  });

  it("spends notes from different epochs with one root per input", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 300_000n,
      utxoLeaf: 301n,
    });
    const firstEpoch = await currentEpoch(appClient);
    const firstRoot = await lastRoot(appClient);

    await sealEpoch(appClient, sender, creator);

    await deposit(appClient, creator, sender, {
      amount: 400_000n,
      utxoLeaf: 302n,
    });
    const secondEpoch = await currentEpoch(appClient);
    const secondRoot = await lastRoot(appClient);

    expect(firstEpoch).not.toBe(secondEpoch);
    expect(firstRoot).not.toBe(secondRoot);

    await spend(appClient, sender, {
      utxoRoots: [firstRoot, secondRoot],
      epochs: [firstEpoch, secondEpoch],
      nullifiers: [303n, 304n],
      utxoLeaves: [305n, 306n],
    });

    const state = await appClient.state.global();
    expect(state.keys.treeIndex).toBe(3n);

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([303n, 304n]));
  });

  it("rejects a sealed root presented with the wrong epoch", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 500n,
      utxoLeaf: 401n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);

    await sealEpoch(appClient, sender, creator);

    // The root is sealed under the previous epoch, not the current one.
    await expect(
      spend(appClient, sender, {
        utxoRoots: [sealedRoot],
        epochs: [sealedEpoch + 1n],
        nullifiers: [402n],
        utxoLeaves: [403n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("rejects mismatched root and epoch counts", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const root = await lastRoot(appClient);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [root],
        epochs: [0n, 0n],
        nullifiers: [501n],
        utxoLeaves: [502n],
      }),
    ).rejects.toThrow(/Epoch count must match nullifier count/);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [root, root],
        epochs: [0n, 0n],
        nullifiers: [503n],
        utxoLeaves: [504n],
      }),
    ).rejects.toThrow(/Root count must match nullifier count/);
  });

  it("withdraws from a sealed epoch root after rotation", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 400_000n,
      utxoLeaf: 601n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);
    await sealEpoch(appClient, sender, creator);

    const recipient = await localnet.generateAccount({ fund: 0n });
    await withdraw(appClient, sender, {
      utxoRoots: [sealedRoot],
      epochs: [sealedEpoch],
      nullifiers: [602n],
      utxoLeaves: [603n],
      recipient: recipient.address.toString(),
      amount: 200_000n,
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([602n]));
  });

  it("rejects spends from an account other than the authorized sender", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(
      spend(appClient, other, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [41n, 42n],
        utxoLeaves: [43n, 44n],
      }),
    ).rejects.toThrow(/txn must be sent from authorized sender/);
  });

  it("spends notes bound to the signing account", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    // Fund the spend fee with a real note so the burned input value covers it.
    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });

    // The contract only sees the owner chain address the proof reveals; a
    // spend whose revealed address matches the authorization transaction's
    // sender is allowed.
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers: [411n, 412n],
      utxoLeaves: [413n, 414n],
      ownerChainAddress: ownerChainAddressField(sender),
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([411n, 412n]));
  });

  it("rejects an owner chain address that does not match the authorization sender", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [421n, 422n],
        utxoLeaves: [423n, 424n],
        // The proof reveals the TEE account, but the grouped authorization
        // payment comes from a different account.
        ownerChainAddress: ownerChainAddressField(sender),
        ownerChainAddressSigner: other,
      }),
    ).rejects.toThrow(/owner chain address does not match txn sender/);
  });

  it("spends notes created without an owner chain address", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      utxoLeaf: 0n,
    });

    // The zero address is a deliberate opt-out: no on-chain address binding is
    // checked, so the spend only relies on the zero-knowledge proof.
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers: [431n, 432n],
      utxoLeaves: [433n, 434n],
      ownerChainAddress: 0n,
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([431n, 432n]));
  });

  it("lets the current sender rotate the sender role", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    expect(await senderKeys(appClient)).toEqual([sender.address.toString()]);

    // The zero-balance sender hands off to the creator, with the creator
    // sponsoring the group fee for this non-fee-covering call.
    await rotateTeeSender(appClient, sender, creator, creator);
    expect(await senderKeys(appClient)).toEqual([creator.address.toString()]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });
    await expect(rotateTeeSender(appClient, other, sender)).rejects.toThrow(
      /txn must be sent from authorized sender/,
    );
  });

  it("rejects a fee that does not cover nullifier box storage", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        fee: 0n,
        nullifiers: [51n, 52n],
        utxoLeaves: [53n, 54n],
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });

  it("rejects fee coverage that does not cover the network fee", async () => {
    const { appClient, creator, sender, appAddress } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 300_000n,
      utxoLeaf: 55n,
    });

    // Measure the storage cost of two nullifier boxes from a valid spend, then
    // leave only 1 µALGO above that cost as fee coverage on the next spend.
    const accountBefore = await localnet.algod
      .accountInformation(appAddress.toString())
      .do();
    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [56n, 57n],
      utxoLeaves: [58n, 59n],
    });
    const accountAfter = await localnet.algod
      .accountInformation(appAddress.toString())
      .do();
    const nullifierMbr = accountAfter.minBalance - accountBefore.minBalance;
    expect(nullifierMbr).toBeGreaterThan(0n);

    await expect(
      spend(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        fee: nullifierMbr + 1n,
        nullifiers: [551n, 552n],
        utxoLeaves: [553n, 554n],
      }),
    ).rejects.toThrow(/Coverage does not cover network fee/);
  });

  it("appends a deposit note and only accepts deposits from the authorized sender", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const beforeRoot = await lastRoot(appClient);
    await deposit(appClient, creator, sender, {
      amount: 100n,
      utxoLeaf: 61n,
    });

    const state = await appClient.state.global();
    expect(state.keys.treeIndex).toBe(1n);
    expect(await lastRoot(appClient)).not.toBe(beforeRoot);

    const other = await localnet.generateAccount({ fund: 1_000_000n });
    await expect(
      appClient.call.deposit({
        sender: other,
        args: {
          payment: {
            sender: other,
            receiver: appClient.appAddress,
            amount: 100n,
          },
          utxoLeaf: 62n,
        },
      }),
    ).rejects.toThrow(/txn must be sent from authorized sender/);
  });

  it("rejects a zero-value deposit", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      deposit(appClient, creator, sender, { amount: 0n, utxoLeaf: 63n }),
    ).rejects.toThrow(/Deposit amount must be positive/);
  });

  it("rejects a deposit payment sent somewhere other than the app", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const other = await localnet.generateAccount({ fund: 0n });

    await expect(
      deposit(appClient, creator, sender, {
        amount: 200_000n,
        paymentReceiver: other.address.toString(),
        utxoLeaf: 65n,
      }),
    ).rejects.toThrow(/Deposit payment must be sent to app/);
  });

  it("withdraws to a recipient, records nullifiers, and appends change", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 500_000n,
      utxoLeaf: 74n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });
    const nullifiers = [71n, 72n];
    const utxoLeaves = [73n];

    await withdraw(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      nullifiers,
      utxoLeaves,
      recipient: recipient.address.toString(),
      amount: 200_000n,
    });

    const state = await appClient.state.global();
    expect(state.keys.treeIndex).toBe(2n);
    expect(state.keys.poolLiability).toBe(100_000n);
    expect(await lastRoot(appClient)).not.toBe(0n);

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([...nullifiers]));
  });

  it("rejects a zero-value withdrawal", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [81n, 82n],
        utxoLeaves: [83n],
        recipient: recipient.address.toString(),
        amount: 0n,
      }),
    ).rejects.toThrow(/Withdrawal amount must be positive/);
  });

  it("rejects a withdrawal that exceeds tracked note liability", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    await deposit(appClient, creator, sender, {
      amount: 100_000n,
      utxoLeaf: 90n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        nullifiers: [91n, 92n],
        utxoLeaves: [93n],
        recipient: recipient.address.toString(),
        amount: 100_000_000n,
      }),
    ).rejects.toThrow(/Pool liability underflow/);
  });

  it("tracks pool liability across spends and withdrawals with change", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      utxoLeaf: 801n,
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(
      1_000_000n,
    );

    await spend(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [802n],
      utxoLeaves: [803n],
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(800_000n);

    const recipient = await localnet.generateAccount({ fund: 0n });
    await withdraw(appClient, sender, {
      utxoRoots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [804n],
      utxoLeaves: [805n],
      recipient: recipient.address.toString(),
      amount: 250_000n,
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(350_000n);
  });

  it("requires epoch box storage to be funded separately from deposits", async () => {
    // Fund only enough for the initial tree, then add two 1-ALGO deposits. With
    // no surplus left, sealing would have to consume note backing to pay for
    // the epoch box.
    const { appClient, creator, sender, appAddress } =
      await deployApp(1_300_000n);
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      utxoLeaf: 701n,
    });
    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      utxoLeaf: 702n,
    });

    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);
    const beforeFailedSeal = await appClient.state.global();

    await expect(sealEpoch(appClient, sender, creator)).rejects.toThrow(
      /Epoch storage must be funded separately from deposits/,
    );

    const afterFailedSeal = await appClient.state.global();
    expect(afterFailedSeal.keys.epochId).toBe(beforeFailedSeal.keys.epochId);
    expect(afterFailedSeal.keys.treeIndex).toBe(
      beforeFailedSeal.keys.treeIndex,
    );
    expect(afterFailedSeal.keys.poolLiability).toBe(2_000_000n);
    expect(await lastRoot(appClient)).toBe(sealedRoot);

    // A separate operator top-up covers the epoch box MBR without touching the
    // deposited principal.
    await localnet
      .composer()
      .addPayment({
        sender: creator,
        receiver: appAddress,
        amount: 500_000n,
        feePercent: 1,
      })
      .execute(localnet.algod);

    await sealEpoch(appClient, sender, creator);

    // The sealed note remains withdrawable after paying for the new storage.
    const recipient = await localnet.generateAccount({ fund: 0n });
    await withdraw(appClient, sender, {
      utxoRoots: [sealedRoot],
      epochs: [sealedEpoch],
      fee: 200_000n,
      nullifiers: [703n],
      utxoLeaves: [],
      recipient: recipient.address.toString(),
      amount: 1_800_000n,
    });
  });

  it("rejects a withdrawal fee that does not cover nullifier box storage", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    await deposit(appClient, creator, sender, {
      amount: 100_000n,
      utxoLeaf: 100n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        utxoRoots: [await lastRoot(appClient)],
        fee: 0n,
        nullifiers: [101n, 102n],
        utxoLeaves: [103n],
        recipient: recipient.address.toString(),
        amount: 1_000n,
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });
});
