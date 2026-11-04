// Verifies a real Barretenberg UltraHonk proof with the staged AVM verifier
// (scripts/avm/HonkVerifierAvm.sol, compiled by `./scripts/ultrahonk.sh
// avm-staged`) on LocalNet.
//
// Verification spans several app calls (one group each): every stage persists
// its results in the verifier's boxes and the next stage continues from them.

import fs from "node:fs";
import path from "node:path";
import algosdk from "algosdk";
import { beforeAll, describe, expect, it } from "vitest";
import { Localnet } from "@algosdk/future";
import { DelegatableDeployer, type DelegatableApp } from "./delegatable.ts";

const PACKAGE = process.env.HONK_PACKAGE ?? "deposit";
const ROOT = path.resolve(import.meta.dirname, "../..");
const BASE = path.join(ROOT, "artifacts", "ultrahonk", PACKAGE);
const DIR = path.join(BASE, "avm-staged");

const LIBRARIES = [
  "AvmLoadLib",
  "AvmSumcheckLib",
  "AvmRelationsLib",
  "AvmShpleminiLib",
  "AvmConsistencyLib",
  "AvmMsmLib",
];

// Work per call for the resumable stages, sized so every call fits in one
// group's opcode budget (the verifier requests its op-ups itself).
const SUMCHECK_ROUNDS_PER_CALL = 6n;
const CONSISTENCY_TERMS_PER_CALL = 80n;
const MSM_POINTS_PER_CALL = 20n;

// Each stage call is grouped with zero-fee padding calls for box I/O quota,
// and pays for up to 256 op-up inner transactions.
const PADDING_TXNS = 12;
const STAGE_FEE = 300_000n;

// Proof chunks must be whole 32-byte words and fit one ABI byte[] argument.
const PROOF_CHUNK = 4064;

const STAGE = {
  proof: 1n,
  loaded: 2n,
  sumcheckRounds: 3n,
  sumcheck: 4n,
  shplemini: 5n,
  consistency: 6n,
  msm: 7n,
  verified: 8n,
};

const localnet = new Localnet();
let caller: Awaited<ReturnType<typeof localnet.generateAccount>>;
let deployer: DelegatableDeployer;
let verifier: DelegatableApp;

const proof = () => new Uint8Array(fs.readFileSync(path.join(BASE, "proof")));

function publicInputs(): Uint8Array[] {
  const bytes = new Uint8Array(
    fs.readFileSync(path.join(BASE, "public_inputs")),
  );
  return Array.from({ length: bytes.length / 32 }, (_, i) =>
    bytes.slice(32 * i, 32 * (i + 1)),
  );
}

beforeAll(async () => {
  try {
    await localnet.algod.status().do();
  } catch (error) {
    throw new Error(
      "LocalNet is not reachable at http://localhost:4001. Start it with `algokit localnet start`.",
      { cause: error },
    );
  }
  for (const file of [
    "proof",
    "public_inputs",
    "avm-staged/HonkVerifier.arc56.json",
  ]) {
    if (!fs.existsSync(path.join(BASE, file))) {
      throw new Error(
        `Missing ${path.join(BASE, file)}. Build it with:\n` +
          `  ./scripts/ultrahonk.sh prove ${PACKAGE}\n` +
          `  ./scripts/ultrahonk.sh avm-staged ${PACKAGE}`,
      );
    }
  }

  caller = await localnet.generateAccount({ fund: 1_000_000_000n });
  deployer = new DelegatableDeployer(localnet, caller);

  const templates: Record<string, bigint> = {};
  for (const library of LIBRARIES) {
    templates[`LIB_${library}`] = (await deployer.deploy(DIR, library)).appId;
  }
  verifier = await deployer.deploy(DIR, "HonkVerifier", templates);
});

async function callStage(name: string, args: algosdk.ABIArgument[] = []) {
  const composer = localnet.composer();
  composer.addMethodCall({
    appID: verifier.appId,
    method: deployer.method(verifier, name),
    methodArgs: args,
    sender: caller,
    staticFee: STAGE_FEE,
  });
  for (const txn of await deployer.padding(PADDING_TXNS)) {
    composer.addTransaction(txn);
  }
  await composer.execute(localnet.algod);
}

async function read(name: string): Promise<unknown> {
  const { methodResults } = await localnet
    .composer()
    .addMethodCall({
      appID: verifier.appId,
      method: deployer.method(verifier, name),
      sender: caller,
      feePercent: 1,
    })
    .simulate(localnet.algod, { skipSignatures: true });
  return methodResults[0].returnValue;
}

const stage = async () => (await read("stage")) as bigint;
const verified = async () => (await read("verified")) as boolean;

/** Call a resumable stage until the verifier reaches `done`. */
async function callUntil(name: string, arg: bigint, done: bigint) {
  for (let calls = 0; (await stage()) !== done; calls++) {
    if (calls >= 32) throw new Error(`${name} did not reach stage ${done}`);
    await callStage(name, [arg]);
  }
}

async function verify(proofBytes: Uint8Array, inputs: Uint8Array[]) {
  await callStage("verifyLoad", [
    proofBytes.slice(0, PROOF_CHUNK),
    proofBytes.slice(PROOF_CHUNK, 2 * PROOF_CHUNK),
    proofBytes.slice(2 * PROOF_CHUNK),
  ]);
  expect(await stage()).toBe(STAGE.proof);

  await callStage("verifyTranscript", [inputs]);
  expect(await stage()).toBe(STAGE.loaded);

  await callUntil(
    "verifySumcheckRounds",
    SUMCHECK_ROUNDS_PER_CALL,
    STAGE.sumcheckRounds,
  );
  await callStage("verifySumcheckRelations");
  expect(await stage()).toBe(STAGE.sumcheck);

  await callStage("verifyShpleminiPrepare");
  expect(await stage()).toBe(STAGE.shplemini);

  await callUntil(
    "verifyConsistency",
    CONSISTENCY_TERMS_PER_CALL,
    STAGE.consistency,
  );
  await callUntil("verifyMsm", MSM_POINTS_PER_CALL, STAGE.msm);

  await callStage("verifyFinalize");
}

describe(`UltraHonk AVM verifier (${PACKAGE})`, () => {
  it("verifies a real proof", { timeout: 900_000 }, async () => {
    await verify(proof(), publicInputs());

    expect(await stage()).toBe(STAGE.verified);
    expect(await verified()).toBe(true);
  });

  it(
    "rejects a proof with a tampered sumcheck univariate",
    { timeout: 300_000 },
    async () => {
      const tampered = proof();
      // The first sumcheck univariate coefficient: after the 8 pairing point
      // limbs, 10 commitments (64 bytes each) and the Libra sum.
      const offset = 8 * 32 + 10 * 64 + 32;
      tampered[offset + 31] ^= 1;

      await expect(verify(tampered, publicInputs())).rejects.toThrow(
        /logic eval error/,
      );
      expect(await stage()).toBe(STAGE.loaded);
      expect(await verified()).toBe(false);
    },
  );

  it(
    "rejects the proof against different public inputs",
    { timeout: 300_000 },
    async () => {
      const inputs = publicInputs();
      inputs[0] = inputs[0].slice();
      inputs[0][31] ^= 1;

      await expect(verify(proof(), inputs)).rejects.toThrow(/logic eval error/);
      expect(await stage()).toBe(STAGE.loaded);
      expect(await verified()).toBe(false);
    },
  );
});
