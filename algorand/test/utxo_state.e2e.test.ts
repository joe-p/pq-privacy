import algosdk from "algosdk";
import { beforeAll, describe, expect, it } from "vitest";
import { Localnet } from "@algosdk/future";
import { UtxoStateClient } from "../generated/UtxoStateClient";

const localnet = new Localnet();
const MIN_BALANCE = 100_000n;
const BN254_MOD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Encode a 32-byte Algorand account the way the spend circuit does. */
function spendAccountField(account: { address: algosdk.Address }): bigint {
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
  appClient: UtxoStateClient;
  appAddress: UtxoStateClient["appAddress"];
};

async function deployApp(funding = 5_000_000n): Promise<DeployedApp> {
  const creator = await localnet.generateAccount({ fund: 10_000_000n });
  // The authorized sender starts with no ALGO. Calls that spend pool funds use
  // the app's fee-coverage path, so the sender never needs its own balance.
  const sender = await localnet.generateAccount({ fund: 0n });

  const { appClient, appAddress } = await UtxoStateClient.create.bare({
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
  appClient: UtxoStateClient,
  creator: DeployedApp["creator"],
  senders: DeployedApp["sender"][],
) {
  await appClient.call.bootstrap({
    sender: creator,
    args: {
      senders: senders.map((sender) => sender.address.toString()),
    },
  });
}

async function senderKeys(appClient: UtxoStateClient): Promise<string[]> {
  const boxes = await appClient.state.box();
  return boxes.maps.teeSenders.map((entry) => entry.key);
}

/**
 * Build the zero-ALGO payment that authorizes a spend.
 *
 * The contract binds the account revealed by the spend proof to this
 * transaction's sender. ARC-4 transaction arguments are placed before the app
 * call in the group, so this payment only authorizes; the fee-coverage payment
 * that follows the app call pays the group fee.
 */
async function authorizationPayment(
  appClient: UtxoStateClient,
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

async function rotateSender(
  appClient: UtxoStateClient,
  sender: DeployedApp["sender"],
  newSender: DeployedApp["sender"],
  feePayer?: DeployedApp["creator"],
) {
  if (!feePayer) {
    return appClient.call.rotateSender({
      sender,
      args: { newSender: newSender.address.toString() },
    });
  }

  return localnet
    .composer()
    .addMethodCall(
      appClient.params.rotateSender({
        sender,
        staticFee: 0n,
        args: { newSender: newSender.address.toString() },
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

async function currentEpoch(appClient: UtxoStateClient): Promise<bigint> {
  const state = await appClient.state.global();
  return state.keys.epochId ?? 0n;
}

async function defaultEpochs(
  appClient: UtxoStateClient,
  count: number,
): Promise<bigint[]> {
  const epoch = await currentEpoch(appClient);
  return Array.from({ length: count }, () => epoch);
}

async function sealEpoch(
  appClient: UtxoStateClient,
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
  appClient: UtxoStateClient,
  sender: DeployedApp["creator"],
  params: {
    roots: bigint[];
    epochs?: bigint[];
    fee?: bigint;
    nullifiers: bigint[];
    outs: bigint[];
    spendAccount?: bigint;
    spendAccountSigner?: DeployedApp["sender"];
  },
) {
  const roots =
    params.roots.length === 1 && params.nullifiers.length > 1
      ? Array.from({ length: params.nullifiers.length }, () => params.roots[0])
      : params.roots;
  const epochs =
    params.epochs ?? (await defaultEpochs(appClient, params.nullifiers.length));
  const spendAccount = params.spendAccount ?? spendAccountField(sender);
  const authPayment = await authorizationPayment(
    appClient,
    params.spendAccountSigner ?? sender,
  );

  return localnet
    .composer()
    .addMethodCall(
      appClient.params.spend({
        sender,
        // The sender may have no ALGO; the authorization payment covers the fee.
        staticFee: 0n,
        args: {
          utxoRoots: roots,
          utxoEpochs: epochs,
          utxoFees: params.fee ?? 200_000n,
          nullifiers: params.nullifiers,
          outs: params.outs,
          utxoSpendAccount: spendAccount,
          utxoSpendAccountTxn: authPayment,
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
  appClient: UtxoStateClient,
  creator: DeployedApp["creator"],
  sender: DeployedApp["sender"],
  params: {
    amount: bigint;
    outputLeaf: bigint;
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
          outputLeaf: params.outputLeaf,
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
  appClient: UtxoStateClient,
  sender: DeployedApp["creator"],
  params: {
    roots: bigint[];
    epochs?: bigint[];
    fee?: bigint;
    nullifiers: bigint[];
    outs: bigint[];
    recipient: string;
    amount: bigint;
    spendAccount?: bigint;
  },
) {
  const roots =
    params.roots.length === 1 && params.nullifiers.length > 1
      ? Array.from({ length: params.nullifiers.length }, () => params.roots[0])
      : params.roots;
  const epochs =
    params.epochs ?? (await defaultEpochs(appClient, params.nullifiers.length));
  const spendAccount = params.spendAccount ?? spendAccountField(sender);
  const authPayment = await authorizationPayment(appClient, sender);

  return localnet
    .composer()
    .addMethodCall(
      appClient.params.withdraw({
        sender,
        // The sender may have no ALGO; the authorization payment covers the fee.
        staticFee: 0n,
        args: {
          utxoRoots: roots,
          utxoEpochs: epochs,
          utxoFees: params.fee ?? 200_000n,
          nullifiers: params.nullifiers,
          outs: params.outs,
          utxoSpendAccount: spendAccount,
          utxoSpendAccountTxn: authPayment,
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

async function lastRoot(appClient: UtxoStateClient): Promise<bigint> {
  return appClient.state.keys.lastComputedRoot();
}

describe("UtxoState e2e", () => {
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
      outputLeaf: 0n,
    });

    // The empty root must be spendable immediately after bootstrap.
    await spend(appClient, sender, {
      roots: [emptyRoot],
      nullifiers: [1n, 2n],
      outs: [3n, 4n],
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
      outputLeaf: 0n,
    });
    await spend(appClient, sender, {
      roots: [emptyRoot],
      nullifiers: [5n],
      outs: [0n],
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
      outputLeaf: 15n,
    });
    expect((await appClient.state.global()).keys.treeIndex).toBe(1n);
  });

  it("records nullifiers and appends output leaves", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const emptyRoot = await lastRoot(appClient);
    const nullifiers = [11n, 12n];
    const outs = [13n, 14n];

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      outputLeaf: 0n,
    });
    await spend(appClient, sender, {
      roots: [emptyRoot],
      nullifiers,
      outs,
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
      outputLeaf: 0n,
    });
    await spend(appClient, sender, {
      roots: [await lastRoot(appClient)],
      nullifiers,
      outs: [23n, 24n],
    });

    await expect(
      spend(appClient, sender, {
        roots: [await lastRoot(appClient)],
        nullifiers,
        outs: [25n, 26n],
      }),
    ).rejects.toThrow(/Nullifier already exists/);
  });

  it("rejects a root that is not in the recent-root cache", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      spend(appClient, sender, {
        roots: [123_456_789n],
        nullifiers: [31n, 32n],
        outs: [33n, 34n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("accepts a sealed epoch root after rotation", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 200_000n,
      outputLeaf: 201n,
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
      roots: [sealedRoot],
      epochs: [sealedEpoch],
      nullifiers: [202n],
      outs: [203n],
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
      outputLeaf: 301n,
    });
    const firstEpoch = await currentEpoch(appClient);
    const firstRoot = await lastRoot(appClient);

    await sealEpoch(appClient, sender, creator);

    await deposit(appClient, creator, sender, {
      amount: 400_000n,
      outputLeaf: 302n,
    });
    const secondEpoch = await currentEpoch(appClient);
    const secondRoot = await lastRoot(appClient);

    expect(firstEpoch).not.toBe(secondEpoch);
    expect(firstRoot).not.toBe(secondRoot);

    await spend(appClient, sender, {
      roots: [firstRoot, secondRoot],
      epochs: [firstEpoch, secondEpoch],
      nullifiers: [303n, 304n],
      outs: [305n, 306n],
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
      outputLeaf: 401n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);

    await sealEpoch(appClient, sender, creator);

    // The root is sealed under the previous epoch, not the current one.
    await expect(
      spend(appClient, sender, {
        roots: [sealedRoot],
        epochs: [sealedEpoch + 1n],
        nullifiers: [402n],
        outs: [403n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("rejects mismatched root and epoch counts", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    const root = await lastRoot(appClient);

    await expect(
      spend(appClient, sender, {
        roots: [root],
        epochs: [0n, 0n],
        nullifiers: [501n],
        outs: [502n],
      }),
    ).rejects.toThrow(/Epoch count must match nullifier count/);

    await expect(
      spend(appClient, sender, {
        roots: [root, root],
        epochs: [0n, 0n],
        nullifiers: [503n],
        outs: [504n],
      }),
    ).rejects.toThrow(/Root count must match nullifier count/);
  });

  it("withdraws from a sealed epoch root after rotation", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 400_000n,
      outputLeaf: 601n,
    });
    const sealedRoot = await lastRoot(appClient);
    const sealedEpoch = await currentEpoch(appClient);
    await sealEpoch(appClient, sender, creator);

    const recipient = await localnet.generateAccount({ fund: 0n });
    await withdraw(appClient, sender, {
      roots: [sealedRoot],
      epochs: [sealedEpoch],
      nullifiers: [602n],
      outs: [603n],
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
        roots: [await lastRoot(appClient)],
        nullifiers: [41n, 42n],
        outs: [43n, 44n],
      }),
    ).rejects.toThrow(/txn must be sent from authorized sender/);
  });

  it("spends notes bound to the signing account", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    // The contract only sees the spend account the proof reveals; a spend whose
    // revealed account matches the authorization transaction's sender is
    // allowed.
    await spend(appClient, sender, {
      roots: [await lastRoot(appClient)],
      nullifiers: [411n, 412n],
      outs: [413n, 414n],
      spendAccount: spendAccountField(sender),
    });

    const boxes = await appClient.state.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([411n, 412n]));
  });

  it("rejects a spend account that does not match the authorization sender", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(
      spend(appClient, sender, {
        roots: [await lastRoot(appClient)],
        nullifiers: [421n, 422n],
        outs: [423n, 424n],
        // The proof reveals the TEE account, but the grouped authorization
        // payment comes from a different account.
        spendAccount: spendAccountField(sender),
        spendAccountSigner: other,
      }),
    ).rejects.toThrow(/spend account does not match txn sender/);
  });

  it("spends notes created without a spend account", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    // The zero address is a deliberate opt-out: no on-chain account binding is
    // checked, so the spend only relies on the zero-knowledge proof.
    await spend(appClient, sender, {
      roots: [await lastRoot(appClient)],
      nullifiers: [431n, 432n],
      outs: [433n, 434n],
      spendAccount: 0n,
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
    await rotateSender(appClient, sender, creator, creator);
    expect(await senderKeys(appClient)).toEqual([creator.address.toString()]);

    const other = await localnet.generateAccount({ fund: 1_000_000n });
    await expect(rotateSender(appClient, other, sender)).rejects.toThrow(
      /txn must be sent from authorized sender/,
    );
  });

  it("rejects a fee that does not cover nullifier box storage", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      spend(appClient, sender, {
        roots: [await lastRoot(appClient)],
        fee: 0n,
        nullifiers: [51n, 52n],
        outs: [53n, 54n],
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });

  it("rejects fee coverage that does not cover the network fee", async () => {
    const { appClient, creator, sender, appAddress } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 300_000n,
      outputLeaf: 55n,
    });

    // Measure the storage cost of two nullifier boxes from a valid spend, then
    // leave only 1 µALGO above that cost as fee coverage on the next spend.
    const accountBefore = await localnet.algod
      .accountInformation(appAddress.toString())
      .do();
    await spend(appClient, sender, {
      roots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [56n, 57n],
      outs: [58n, 59n],
    });
    const accountAfter = await localnet.algod
      .accountInformation(appAddress.toString())
      .do();
    const nullifierMbr = accountAfter.minBalance - accountBefore.minBalance;
    expect(nullifierMbr).toBeGreaterThan(0n);

    await expect(
      spend(appClient, sender, {
        roots: [await lastRoot(appClient)],
        fee: nullifierMbr + 1n,
        nullifiers: [551n, 552n],
        outs: [553n, 554n],
      }),
    ).rejects.toThrow(/Coverage does not cover network fee/);
  });

  it("appends a deposit note and only accepts deposits from the authorized sender", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    const beforeRoot = await lastRoot(appClient);
    await deposit(appClient, creator, sender, {
      amount: 100n,
      outputLeaf: 61n,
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
          outputLeaf: 62n,
        },
      }),
    ).rejects.toThrow(/txn must be sent from authorized sender/);
  });

  it("rejects a zero-value deposit", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await expect(
      deposit(appClient, creator, sender, { amount: 0n, outputLeaf: 63n }),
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
        outputLeaf: 65n,
      }),
    ).rejects.toThrow(/Deposit payment must be sent to app/);
  });

  it("withdraws to a recipient, records nullifiers, and appends change", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);

    await deposit(appClient, creator, sender, {
      amount: 500_000n,
      outputLeaf: 74n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });
    const nullifiers = [71n, 72n];
    const outs = [73n];

    await withdraw(appClient, sender, {
      roots: [await lastRoot(appClient)],
      nullifiers,
      outs,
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
        roots: [await lastRoot(appClient)],
        nullifiers: [81n, 82n],
        outs: [83n],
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
      outputLeaf: 90n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        roots: [await lastRoot(appClient)],
        nullifiers: [91n, 92n],
        outs: [93n],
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
      outputLeaf: 801n,
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(
      1_000_000n,
    );

    await spend(appClient, sender, {
      roots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [802n],
      outs: [803n],
    });
    expect((await appClient.state.global()).keys.poolLiability).toBe(800_000n);

    const recipient = await localnet.generateAccount({ fund: 0n });
    await withdraw(appClient, sender, {
      roots: [await lastRoot(appClient)],
      fee: 200_000n,
      nullifiers: [804n],
      outs: [805n],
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
      outputLeaf: 701n,
    });
    await deposit(appClient, creator, sender, {
      amount: 1_000_000n,
      outputLeaf: 702n,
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
      roots: [sealedRoot],
      epochs: [sealedEpoch],
      fee: 200_000n,
      nullifiers: [703n],
      outs: [],
      recipient: recipient.address.toString(),
      amount: 1_800_000n,
    });
  });

  it("rejects a withdrawal fee that does not cover nullifier box storage", async () => {
    const { appClient, creator, sender } = await deployApp();
    await bootstrap(appClient, creator, [sender]);
    await deposit(appClient, creator, sender, {
      amount: 100_000n,
      outputLeaf: 100n,
    });
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, sender, {
        roots: [await lastRoot(appClient)],
        fee: 0n,
        nullifiers: [101n, 102n],
        outs: [103n],
        recipient: recipient.address.toString(),
        amount: 1_000n,
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });
});
