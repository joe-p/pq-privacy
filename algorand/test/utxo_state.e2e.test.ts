import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { ARC56AppClient, Localnet, type ARC56Contract } from "@algosdk/future";

const algorandDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

const localnet = new Localnet();

let arc56: ARC56Contract;
let buildDir: string;

beforeAll(async () => {
  buildDir = mkdtempSync(path.join(tmpdir(), "pq-privacy-arc56-"));

  const puyaTs = path.join(
    algorandDir,
    "node_modules",
    ".bin",
    process.platform === "win32" ? "puya-ts.cmd" : "puya-ts",
  );

  execFileSync(
    puyaTs,
    [
      "contracts/utxo_state.algo.ts",
      "--out-dir",
      buildDir,
      "--output-arc56",
      "--no-output-arc32",
      "--no-output-teal",
      "--no-output-source-map",
    ],
    { cwd: algorandDir, stdio: "pipe" },
  );

  arc56 = JSON.parse(
    readFileSync(path.join(buildDir, "UtxoState.arc56.json"), "utf8"),
  ) as ARC56Contract;

  try {
    await localnet.algod.status().do();
  } catch (error) {
    throw new Error(
      "LocalNet is not reachable at http://localhost:4001. Start it with `algokit localnet start` before running the e2e tests.",
      { cause: error },
    );
  }
});

afterAll(() => {
  if (buildDir) rmSync(buildDir, { recursive: true, force: true });
});

type DeployedApp = {
  creator: Awaited<ReturnType<typeof localnet.generateAccount>>;
  appClient: ARC56AppClient;
  appId: bigint;
  appAddress: ARC56AppClient["appAddress"];
};

async function deployApp(): Promise<DeployedApp> {
  const creator = await localnet.generateAccount({ fund: 10_000_000n });

  const { appClient, appId, appAddress } = await ARC56AppClient.bareCreate({
    arc56,
    algod: localnet.algod,
    sender: creator,
  });

  // The app account pays the MBR for the tree boxes and nullifier boxes.
  await localnet
    .composer()
    .addPayment({
      sender: creator,
      receiver: appAddress,
      amount: 5_000_000n,
      feePercent: 1,
    })
    .execute(localnet.algod);

  return { creator, appClient, appId, appAddress };
}

async function bootstrap(
  appClient: ARC56AppClient,
  creator: DeployedApp["creator"],
) {
  await appClient.methodCall({
    sender: creator,
    method: "bootstrapMerkleTree",
    methodArgs: [],
  });
}

async function spend(
  appClient: ARC56AppClient,
  sender: DeployedApp["creator"],
  params: {
    root: bigint;
    fee?: bigint;
    nullifiers: bigint[];
    outs: bigint[];
  },
) {
  return appClient.methodCall({
    sender,
    method: "spend",
    methodArgs: [
      params.root,
      params.fee ?? 100_000n,
      params.nullifiers,
      params.outs,
    ],
  });
}

async function deposit(
  appClient: ARC56AppClient,
  sender: DeployedApp["creator"],
  params: {
    amount: bigint;
    outputLeaf: bigint;
    paymentReceiver?: string;
  },
) {
  return appClient.methodCall({
    sender,
    method: "deposit",
    methodArgs: [
      {
        sender,
        receiver: params.paymentReceiver ?? appClient.appAddress,
        amount: params.amount,
      },
      params.outputLeaf,
    ],
  });
}

async function withdraw(
  appClient: ARC56AppClient,
  sender: DeployedApp["creator"],
  params: {
    root: bigint;
    fee?: bigint;
    nullifiers: bigint[];
    outs: bigint[];
    recipient: string;
    amount: bigint;
  },
) {
  return appClient.methodCall({
    sender,
    method: "withdraw",
    methodArgs: [
      params.root,
      params.fee ?? 100_000n,
      params.nullifiers,
      params.outs,
      params.recipient,
      params.amount,
    ],
  });
}

async function lastRoot(appClient: ARC56AppClient): Promise<bigint> {
  return appClient.getState.key<bigint>("lastComputedRoot");
}

describe("UtxoState e2e", () => {
  it("bootstraps the tree and seeds the empty root", async () => {
    const { appClient, creator } = await deployApp();

    await bootstrap(appClient, creator);

    const state = await appClient.getState.global();
    expect(state.keys.treeIndex).toBe(0n);
    expect(state.keys.epochId).toBe(0n);
    expect(state.keys.rootCounter).toBe(1n);

    const emptyRoot = await lastRoot(appClient);
    expect(emptyRoot).not.toBe(0n);

    // The empty root must be spendable immediately after bootstrap.
    await spend(appClient, creator, {
      root: emptyRoot,
      nullifiers: [1n, 2n],
      outs: [3n, 4n],
    });

    const after = await appClient.getState.global();
    expect(after.keys.treeIndex).toBe(2n);
    expect(await lastRoot(appClient)).not.toBe(emptyRoot);
  });

  it("rejects bootstrapping an already initialized tree", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    await expect(bootstrap(appClient, creator)).rejects.toThrow(
      /Merkle tree already initialized/,
    );
  });

  it("records nullifiers and appends output leaves", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    const emptyRoot = await lastRoot(appClient);
    const nullifiers = [11n, 12n];
    const outs = [13n, 14n];

    await spend(appClient, creator, { root: emptyRoot, nullifiers, outs });

    const global = await appClient.getState.global();
    expect(global.keys.treeIndex).toBe(2n);
    expect(global.keys.rootCounter).toBe(3n);
    expect(await lastRoot(appClient)).not.toBe(emptyRoot);

    const boxes = await appClient.getState.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([...nullifiers]));
  });

  it("rejects a nullifier that has already been spent", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    const nullifiers = [21n, 22n];
    await spend(appClient, creator, {
      root: await lastRoot(appClient),
      nullifiers,
      outs: [23n, 24n],
    });

    await expect(
      spend(appClient, creator, {
        root: await lastRoot(appClient),
        nullifiers,
        outs: [25n, 26n],
      }),
    ).rejects.toThrow(/Nullifier already exists/);
  });

  it("rejects a root that is not in the recent-root cache", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    await expect(
      spend(appClient, creator, {
        root: 123_456_789n,
        nullifiers: [31n, 32n],
        outs: [33n, 34n],
      }),
    ).rejects.toThrow(/Invalid UTXO root/);
  });

  it("rejects spends from an account other than the creator", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    const other = await localnet.generateAccount({ fund: 1_000_000n });

    await expect(
      spend(appClient, other, {
        root: await lastRoot(appClient),
        nullifiers: [41n, 42n],
        outs: [43n, 44n],
      }),
    ).rejects.toThrow(/txn must be sent from creator/);
  });

  it("rejects a fee that does not cover nullifier box storage", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    await expect(
      spend(appClient, creator, {
        root: await lastRoot(appClient),
        fee: 0n,
        nullifiers: [51n, 52n],
        outs: [53n, 54n],
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });

  it("appends a deposit note and only accepts deposits from the creator", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    const beforeRoot = await lastRoot(appClient);
    await deposit(appClient, creator, { amount: 100n, outputLeaf: 61n });

    const state = await appClient.getState.global();
    expect(state.keys.treeIndex).toBe(1n);
    expect(await lastRoot(appClient)).not.toBe(beforeRoot);

    const other = await localnet.generateAccount({ fund: 1_000_000n });
    await expect(
      deposit(appClient, other, { amount: 100n, outputLeaf: 62n }),
    ).rejects.toThrow(/txn must be sent from creator/);
  });

  it("rejects a zero-value deposit", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    await expect(
      deposit(appClient, creator, { amount: 0n, outputLeaf: 63n }),
    ).rejects.toThrow(/Deposit amount must be positive/);
  });

  it("rejects a deposit payment sent somewhere other than the app", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);
    const other = await localnet.generateAccount({ fund: 0n });

    await expect(
      deposit(appClient, creator, {
        amount: 200_000n,
        paymentReceiver: other.address.toString(),
        outputLeaf: 65n,
      }),
    ).rejects.toThrow(/Deposit payment must be sent to app/);
  });

  it("withdraws to a recipient, records nullifiers, and appends change", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);

    const recipient = await localnet.generateAccount({ fund: 0n });
    const nullifiers = [71n, 72n];
    const outs = [73n];

    await withdraw(appClient, creator, {
      root: await lastRoot(appClient),
      nullifiers,
      outs,
      recipient: recipient.address.toString(),
      amount: 200_000n,
    });

    const state = await appClient.getState.global();
    expect(state.keys.treeIndex).toBe(1n);
    expect(await lastRoot(appClient)).not.toBe(0n);

    const boxes = await appClient.getState.box();
    const storedNullifiers = boxes.maps.nullifiers.map((entry) => entry.key);
    expect(storedNullifiers).toEqual(expect.arrayContaining([...nullifiers]));
  });

  it("rejects a zero-value withdrawal", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, creator, {
        root: await lastRoot(appClient),
        nullifiers: [81n, 82n],
        outs: [83n],
        recipient: recipient.address.toString(),
        amount: 0n,
      }),
    ).rejects.toThrow(/Withdrawal amount must be positive/);
  });

  it("rejects a withdrawal that exceeds the pool balance", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, creator, {
        root: await lastRoot(appClient),
        nullifiers: [91n, 92n],
        outs: [93n],
        recipient: recipient.address.toString(),
        amount: 100_000_000n,
      }),
    ).rejects.toThrow(/Insufficient pool balance for withdrawal/);
  });

  it("rejects a withdrawal fee that does not cover nullifier box storage", async () => {
    const { appClient, creator } = await deployApp();
    await bootstrap(appClient, creator);
    const recipient = await localnet.generateAccount({ fund: 0n });

    await expect(
      withdraw(appClient, creator, {
        root: await lastRoot(appClient),
        fee: 0n,
        nullifiers: [101n, 102n],
        outs: [103n],
        recipient: recipient.address.toString(),
        amount: 1_000n,
      }),
    ).rejects.toThrow(/Fees do not cover storage cost/);
  });
});
