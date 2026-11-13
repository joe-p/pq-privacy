import fs from 'node:fs'
import path from 'node:path'
import { parseProverToml } from '../scripts/prover-toml.js'
import { circuits, createProver, type CircuitName } from '../src/index.js'

/**
 * Prove a bundled circuit from a `Prover.toml`.
 *
 * Usage:
 *   prove.ts <circuit> <input.toml> <out-dir>
 *
 * Writes `vk`, `proof` and `public_inputs` to the output directory and prints
 * one JSON object to stdout. Exit codes: 0 proved, 1 failure.
 */

function output(value: unknown): void {
  console.log(JSON.stringify(value))
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

async function main(): Promise<number> {
  const [circuitName, inputPath, outDir] = process.argv.slice(2)
  if (circuitName === undefined || inputPath === undefined || outDir === undefined) {
    output({ status: 'error', message: 'usage: prove.ts <circuit> <input.toml> <out-dir>' })
    return 1
  }

  const circuit = circuits[circuitName as CircuitName]
  if (circuit === undefined) {
    output({
      status: 'error',
      message: `unknown circuit '${circuitName}'; expected one of ${Object.keys(circuits).join(', ')}`,
    })
    return 1
  }

  const prover = await createProver()
  try {
    const inputs = parseProverToml(fs.readFileSync(inputPath, 'utf-8'))
    const proof = await prover.prove(circuit, inputs)

    fs.mkdirSync(outDir, { recursive: true })
    fs.writeFileSync(path.join(outDir, 'vk'), circuit.vk)
    fs.writeFileSync(path.join(outDir, 'proof'), proof.proof)
    fs.writeFileSync(path.join(outDir, 'public_inputs'), proof.publicInputs)

    output({ status: 'proved', circuit: circuitName, outDir })
    return 0
  } finally {
    await prover.dispose()
  }
}

main()
  .then((code) => {
    process.exitCode = code
  })
  .catch((error) => {
    output({ status: 'error', message: messageOf(error) })
    process.exitCode = 1
  })
