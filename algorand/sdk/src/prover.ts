import { Barretenberg, UltraHonkBackend, UltraHonkVerifierBackend } from '@aztec-foundation/bb.js'
import type { BackendOptions, BackendType } from '@aztec-foundation/bb.js'
import { Noir } from '@noir-lang/noir_js'
import type { InputMap } from '@noir-lang/noir_js'
import { bytes32ToField, fieldToBytes32, concatBytes } from './bytes.js'
import { PublicInputsLengthError, ProverUnavailableError } from './errors.js'
import { deposit, spend2x2, withdraw } from './circuits.generated.js'
import { toNoirInputs } from './inputs.js'
import type { CircuitArtifact, DepositInputs, Proof, Spend2x2Inputs, WithdrawInputs } from './types.js'
import { checkVerificationKey, publicInputCountFromVerificationKey } from './vk.js'

export type ProverOptions = {
  /** Worker threads for the proving backend. Defaults to bb.js's choice for the environment. */
  threads?: number
  /** Force a bb.js backend, for example `BackendType.Wasm` in tests. */
  backend?: BackendType
  /** Where bb.js downloads or caches the CRS files */
  crsPath?: string
  /** Number of G1 points to initialize the CRS with, for WASM backends */
  srsSize?: number
}

export type ProveOptions = {
  /** Skip Noir execution and prove this gzipped witness instead */
  witness?: Uint8Array
}

export type VerifyLocalOptions = {
  proof: Uint8Array
  publicInputs: Uint8Array
  verificationKey: Uint8Array
}

/** Proves circuits and checks proofs locally. The security check is the on-chain verifier. */
export interface Prover {
  prove(circuit: CircuitArtifact, inputs: Record<string, unknown>, options?: ProveOptions): Promise<Proof>
  deposit(inputs: DepositInputs, options?: ProveOptions): Promise<Proof>
  spend2x2(inputs: Spend2x2Inputs, options?: ProveOptions): Promise<Proof>
  withdraw(inputs: WithdrawInputs, options?: ProveOptions): Promise<Proof>
  verifyLocal(options: VerifyLocalOptions): Promise<boolean>
  dispose(): Promise<void>
}

/**
 * Create a prover.
 *
 * The bb.js backend is initialized lazily on the first prove or verify call and
 * reused until `dispose`, so creating a prover is cheap.
 */
export async function createProver(options: ProverOptions = {}): Promise<Prover> {
  let backend: Promise<Barretenberg> | undefined

  const api = (): Promise<Barretenberg> => {
    if (backend === undefined) {
      const backendOptions: BackendOptions = {
        backend: options.backend,
        threads: options.threads,
        crsPath: options.crsPath,
        srsSize: options.srsSize,
      }
      backend = Barretenberg.new(backendOptions).catch((error: unknown) => {
        backend = undefined
        throw new ProverUnavailableError('could not initialize the proving backend', { cause: error })
      })
    }
    return backend
  }

  const proveWith = async (
    circuit: CircuitArtifact,
    inputs: Record<string, unknown>,
    proveOptions?: ProveOptions,
  ): Promise<Proof> => {
    const instance = await api()

    let witness = proveOptions?.witness
    if (witness === undefined) {
      const noir = new Noir(circuit.artifact)
      witness = (await noir.execute(toNoirInputs(circuit.name, inputs) as InputMap)).witness
    }

    const honk = new UltraHonkBackend(circuit.artifact.bytecode, instance)
    const result = await honk.generateProof(witness, { verifierTarget: 'evm' })

    const publicInputs = concatBytes(result.publicInputs.map(fieldToBytes32))
    const expected = publicInputCountFromVerificationKey(circuit.vk)
    if (publicInputs.length !== expected * 32) {
      throw new PublicInputsLengthError(
        `proof has ${publicInputs.length / 32} public inputs, but the verification key declares ${expected}`,
      )
    }

    return { proof: result.proof, publicInputs }
  }

  return {
    prove: proveWith,
    deposit: (inputs, proveOptions) => proveWith(deposit, inputs as unknown as Record<string, unknown>, proveOptions),
    spend2x2: (inputs, proveOptions) =>
      proveWith(spend2x2, inputs as unknown as Record<string, unknown>, proveOptions),
    withdraw: (inputs, proveOptions) =>
      proveWith(withdraw, inputs as unknown as Record<string, unknown>, proveOptions),

    async verifyLocal({ proof, publicInputs, verificationKey }: VerifyLocalOptions): Promise<boolean> {
      checkVerificationKey(verificationKey)
      const expected = publicInputCountFromVerificationKey(verificationKey)
      if (publicInputs.length !== expected * 32) {
        throw new PublicInputsLengthError(
          `public inputs are ${publicInputs.length} bytes, but the verification key declares ${expected} field elements`,
        )
      }

      const inputs: `0x${string}`[] = []
      for (let offset = 0; offset < publicInputs.length; offset += 32) {
        inputs.push(bytes32ToField(publicInputs.subarray(offset, offset + 32)))
      }

      const verifier = new UltraHonkVerifierBackend(await api())
      try {
        return await verifier.verifyProof({ proof, publicInputs: inputs, verificationKey }, { verifierTarget: 'evm' })
      } catch (error) {
        // bb.js aborts on points it cannot deserialize instead of returning a
        // negative verdict. A malformed proof or key is a rejected proof, not an
        // infrastructure failure, so report it as `false`.
        if (error instanceof Error && /deserialize|not on the curve|invalid point/i.test(error.message)) {
          return false
        }
        throw error
      }
    },

    async dispose(): Promise<void> {
      if (backend === undefined) return
      const instance = await backend
      backend = undefined
      await instance.destroy()
    },
  }
}
