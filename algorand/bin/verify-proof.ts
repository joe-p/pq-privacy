import { Localnet } from "@algosdk/future";
import fs from "node:fs";
import path from "node:path";
import { UltraHonkVerifier } from "../algorand-ultrahonk/src/index.ts";

/**
 * Verify an UltraHonk proof with the Algorand HonkVerifier logic sig on LocalNet.
 *
 * Usage:
 *   verify-proof.ts <vk> <proof> <public-inputs>
 *   verify-proof.ts --preflight
 *
 * Prints one JSON object to stdout. Logs, warnings and crashes go to stderr.
 * Exit codes: 0 accepted/ready, 1 rejected, 2 infrastructure failure.
 */

const ARTIFACTS_DIR = path.join(
  import.meta.dirname,
  "../algorand-ultrahonk/artifacts",
);

function output(value: unknown): void {
  console.log(JSON.stringify(value));
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function preflight(): Promise<number> {
  try {
    const major = Number(process.versions.node.split(".")[0]);
    if (!Number.isFinite(major) || major < 22) {
      output({
        status: "missing",
        tool: "node",
        install: "Install Node 22.11 or newer",
      });
      return 2;
    }

    for (const name of ["HonkVerifier.teal", "BudgetDonor.teal"]) {
      if (!fs.existsSync(path.join(ARTIFACTS_DIR, name))) {
        output({
          status: "missing",
          tool: name,
          install: "Run `npm run build` in algorand/algorand-ultrahonk",
        });
        return 2;
      }
    }

    const localnet = new Localnet();
    try {
      await localnet.algod.status().do();
    } catch {
      output({
        status: "unavailable",
        service: "algod",
        reason: "Start LocalNet with `algokit localnet start`",
      });
      return 2;
    }

    output({ status: "ready" });
    return 0;
  } catch (error) {
    output({
      status: "unavailable",
      service: "preflight",
      reason: messageOf(error),
    });
    return 2;
  }
}

async function verify(
  vkPath: string,
  proofPath: string,
  publicInputsPath: string,
): Promise<number> {
  try {
    const vk = new Uint8Array(fs.readFileSync(vkPath));
    const proof = new Uint8Array(fs.readFileSync(proofPath));
    const publicInputs = new Uint8Array(fs.readFileSync(publicInputsPath));

    const localnet = new Localnet();
    const verifier = await UltraHonkVerifier.compile(localnet.algod, vk);
    const feePayer = await localnet.generateAccount({ fund: 10_000_000n });
    const group = verifier.verifyProof({ proof, publicInputs, feePayer });

    try {
      const result = await group.execute(localnet.algod);
      output({
        status: "accepted",
        round: Number(result.confirmedRound),
        address: verifier.address.toString(),
      });
      return 0;
    } catch (error) {
      // Only an assert reaching the verifier's source map is a proof rejection.
      // Transport, compile and account failures must not look like rejections.
      const reason =
        error instanceof Error ? verifier.rejectionReason(error) : undefined;
      if (reason !== undefined) {
        output({ status: "rejected", reason });
        return 1;
      }

      output({ status: "error", message: messageOf(error) });
      return 2;
    }
  } catch (error) {
    output({ status: "error", message: messageOf(error) });
    return 2;
  }
}

async function main(): Promise<number> {
  const args = process.argv.slice(2);

  if (args.length === 1 && args[0] === "--preflight") {
    return preflight();
  }

  if (args.length !== 3) {
    output({
      status: "error",
      message:
        "usage: verify-proof.ts <vk> <proof> <public-inputs> | verify-proof.ts --preflight",
    });
    return 2;
  }

  return verify(args[0], args[1], args[2]);
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((error) => {
    output({ status: "error", message: messageOf(error) });
    process.exitCode = 2;
  });
