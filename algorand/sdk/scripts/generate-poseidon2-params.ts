// Regenerate the Poseidon2 parameter tables used by `src/poseidon2.ts`.
//
// Two sources, because the pool uses two different Poseidon2 instantiations:
//
//  - the AVM's `poseidon2 BN254t2` opcode (Merkle nodes), whose constants live
//    in the in-repo Noir module `circuit/pool/src/avm_poseidon2.nr`;
//  - the Noir `poseidon2` package (t3 owner hashes and nullifiers, t8 note
//    commitments), whose constants are the ones in the `taceo-poseidon2` crate
//    that the Rust host uses as its reference implementation.
//
// `--check` regenerates into memory and fails when the committed file differs,
// which is the drift check for both sources.
import fs from 'node:fs'
import path from 'node:path'

const sdkDir = path.join(import.meta.dirname, '..')
const outPath = path.join(sdkDir, 'src', 'poseidon2-params.generated.ts')
const avmModulePath = path.join(sdkDir, '..', '..', 'circuit', 'pool', 'src', 'avm_poseidon2.nr')

type Params = {
  name: string
  t: number
  roundsF: number
  roundsP: number
  matDiagM1: bigint[]
  externalRc: bigint[][]
  internalRc: bigint[]
}

function chunk<T>(values: T[], size: number): T[][] {
  const rows: T[][] = []
  for (let i = 0; i < values.length; i += size) rows.push(values.slice(i, i + size))
  return rows
}

function requireCount(name: string, values: unknown[], expected: number) {
  if (values.length !== expected) {
    throw new Error(`${name}: expected ${expected} constants, parsed ${values.length}`)
  }
}

/** The `global NAME: ... = [ ... ];` block of a Noir source file */
function noirBlock(source: string, name: string): string {
  return blockOf(source, `global ${name}`, 'noir', name)
}

function noirHexValues(block: string): bigint[] {
  return Array.from(block.matchAll(/0x([0-9a-fA-F]+)/g), (match) => BigInt(`0x${match[1]}`))
}

/** The `const NAME: ... = [ ... ];` block of a Rust source file */
function rustBlock(source: string, name: string): string {
  return blockOf(source, `const ${name}`, 'rust', name)
}

/**
 * Slice out a constant's array literal by matching brackets from its `= [`.
 *
 * Matching is necessary because the type annotation contains `];` for nested
 * arrays (for example `[[Field; 2]; 3]`), and single-line constants end with
 * `];` on the same line.
 */
function blockOf(source: string, marker: string, language: string, name: string): string {
  const start = source.indexOf(marker)
  if (start === -1) throw new Error(`could not find ${language} constant ${name}`)

  const open = source.indexOf('[', source.indexOf('=', start))
  if (open === -1) throw new Error(`could not find the value of ${language} constant ${name}`)

  let depth = 0
  for (let index = open; index < source.length; index++) {
    const char = source[index]
    if (char === '[') depth++
    else if (char === ']') {
      depth--
      if (depth === 0) return source.slice(open, index + 1)
    }
  }

  throw new Error(`unbalanced brackets in ${language} constant ${name}`)
}

function rustDecimalValues(block: string): bigint[] {
  return Array.from(block.matchAll(/MontFp!\("(\d+)"\)/g), (match) => BigInt(match[1]))
}

function avmParams(): Params {
  const source = fs.readFileSync(avmModulePath, 'utf-8')
  const roundsF = 6
  const roundsP = 50
  const t = 2

  // The AVM permutation is 3 initial and 3 final full rounds, i.e.
  // `FULL_INITIAL ++ FULL_FINAL`.
  const externalRc = [
    ...noirHexValues(noirBlock(source, 'FULL_INITIAL')),
    ...noirHexValues(noirBlock(source, 'FULL_FINAL')),
  ]
  const internalRc = noirHexValues(noirBlock(source, 'PARTIAL'))

  requireCount('FULL_INITIAL + FULL_FINAL', externalRc, roundsF * t)
  requireCount('PARTIAL', internalRc, roundsP)

  // `internal` is `[sum + x0, sum + 2 * x1]`, i.e. diagonal [2, 3] = this + 1
  return {
    name: 'POSEIDON2_BN254_T2_AVM',
    t,
    roundsF,
    roundsP,
    matDiagM1: [1n, 2n],
    externalRc: chunk(externalRc, t),
    internalRc,
  }
}

/** Locate a BN254 parameter file in the pinned `taceo-poseidon2` crate source */
function taceoSource(fileName: string): string {
  const roots = [
    process.env.CARGO_HOME && path.join(process.env.CARGO_HOME, 'registry', 'src'),
    path.join(process.env.HOME ?? '', '.cargo', 'registry', 'src'),
  ].filter((root): root is string => typeof root === 'string')

  for (const root of roots) {
    if (!fs.existsSync(root)) continue
    for (const registry of fs.readdirSync(root)) {
      const dir = path.join(root, registry)
      for (const entry of fs.readdirSync(dir)) {
        if (!entry.startsWith('taceo-poseidon2-')) continue
        const candidate = path.join(dir, entry, 'src', 'bn254', fileName)
        if (fs.existsSync(candidate)) return fs.readFileSync(candidate, 'utf-8')
      }
    }
  }

  throw new Error(
    `could not find taceo-poseidon2/src/bn254/${fileName}. Run \`cargo fetch\` in the repository root first.`,
  )
}

function taceoParams(fileName: string, expected: Params): Params {
  const source = taceoSource(fileName)
  const { t, roundsF, roundsP } = expected

  const matDiagM1 = rustDecimalValues(rustBlock(source, 'MAT_DIAG_M_1'))
  const externalRc = rustDecimalValues(rustBlock(source, 'EXTERNAL_RC'))
  const internalRc = rustDecimalValues(rustBlock(source, 'INTERNAL_RC'))

  requireCount('MAT_DIAG_M_1', matDiagM1, t)
  requireCount('EXTERNAL_RC', externalRc, roundsF * t)
  requireCount('INTERNAL_RC', internalRc, roundsP)

  return { ...expected, matDiagM1, externalRc: chunk(externalRc, t), internalRc }
}

function formatTable(params: Params, indent: string): string {
  const rows = params.externalRc
    .map((row) => `${indent}  [${row.map((value) => `${value}n`).join(', ')}],`)
    .join('\n')
  const internal = params.internalRc.map((value) => `${indent}  ${value}n,`).join('\n')
  const diag = params.matDiagM1.map((value) => `${value}n`).join(', ')

  return [
    `export const ${params.name}: Poseidon2Params = {`,
    `  t: ${params.t},`,
    `  roundsF: ${params.roundsF},`,
    `  roundsP: ${params.roundsP},`,
    `  matDiagM1: [${diag}],`,
    '  externalRc: [',
    rows,
    '  ],',
    '  internalRc: [',
    internal,
    '  ],',
    '}',
  ].join('\n')
}

function generate(): string {
  const t2 = avmParams()
  const t3 = taceoParams('t3.rs', {
    name: 'POSEIDON2_BN254_T3',
    t: 3,
    roundsF: 8,
    roundsP: 56,
    matDiagM1: [],
    externalRc: [],
    internalRc: [],
  })
  const t8 = taceoParams('t8.rs', {
    name: 'POSEIDON2_BN254_T8',
    t: 8,
    roundsF: 8,
    roundsP: 57,
    matDiagM1: [],
    externalRc: [],
    internalRc: [],
  })

  return `// Generated by scripts/generate-poseidon2-params.ts - do not edit by hand.
//
// Run \`pnpm gen:poseidon2-params\` to regenerate and \`pnpm check:poseidon2-params\`
// to verify the committed tables against their sources.

import type { Poseidon2Params } from './poseidon2.js'

/**
 * The AVM \`poseidon2 BN254t2\` permutation: width 2, 6 full rounds, 50 partial
 * rounds, constants generated by gnark-crypto. Mirrored from
 * \`circuit/pool/src/avm_poseidon2.nr\`.
 */
${formatTable(t2, '')}

/**
 * The Noir \`poseidon2::bn254::permutation::t3\` permutation used for owner hashes
 * and nullifiers. Constants from \`taceo-poseidon2\` 0.3.1 (bn254/t3.rs).
 */
${formatTable(t3, '')}

/**
 * The Noir \`poseidon2::bn254::permutation::t8\` permutation used for note
 * commitments. Constants from \`taceo-poseidon2\` 0.3.1 (bn254/t8.rs).
 */
${formatTable(t8, '')}
`
}

const generated = generate()

if (process.argv.includes('--check')) {
  const current = fs.existsSync(outPath) ? fs.readFileSync(outPath, 'utf-8') : ''
  if (current !== generated) {
    console.error(`${path.relative(sdkDir, outPath)} is out of date. Run \`pnpm gen:poseidon2-params\`.`)
    process.exit(1)
  }
  console.log(`${path.relative(sdkDir, outPath)} is up to date`)
} else {
  fs.writeFileSync(outPath, generated)
  console.log(`wrote ${path.relative(sdkDir, outPath)}`)
}
