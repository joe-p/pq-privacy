import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

/**
 * Drives the real `sgx-app` enclave binary over its TCP signing socket.
 *
 * The enclave runs on the host target with the repository's mock SGX backend, so
 * no SGX hardware is needed: the sealing and signing logic is the production code
 * path, only the CPU instructions are emulated. Its sealed seed is stored by the
 * `storage-shim` host process, exactly as a real host would store the opaque
 * sealed blob.
 *
 * Wire protocol (`sgx-app/src/main.rs`):
 *
 * ```text
 * 0x01                     -> [ML-DSA-65 vk][Ed25519 vk]
 * 0x02 [message]           -> [ML-DSA-65 sig][Ed25519 sig]
 * 0x03 [verifier.pkv][proof.np][public inputs]
 *                          -> 0x00 [signed message][ML-DSA-65 sig][Ed25519 sig]
 *                             or 0x01 [error string]
 * ```
 *
 * where every `[...]` is a `u32le` length followed by that many bytes.
 */

/** The repository root, resolved from this file (`algorand/test/sgx-enclave.ts`) */
export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')

/** The binaries this harness runs, all built into `target/debug` */
type Binary = 'sgx-app' | 'storage-shim' | 'provekit-artifacts'

/**
 * Whether everything the enclave e2e test needs is installed.
 *
 * The enclave itself only needs `cargo`, but producing a proof it will accept
 * needs `nargo` and `provekit-cli`.
 */
export function sgxToolchainAvailable(): boolean {
  const has = (command: string) => {
    try {
      execFileSync('sh', ['-c', `command -v ${command} >/dev/null 2>&1`], { stdio: 'ignore' })
      return true
    } catch {
      return false
    }
  }
  return has('cargo') && has('nargo') && has('provekit-cli')
}

/** Build the enclave, its storage shim and the ProveKit artifact helper */
export function buildSgxBinaries(): void {
  try {
    execFileSync('cargo', ['build', '-p', 'sgx-app', '-p', 'e2e'], {
      cwd: REPO_ROOT,
      stdio: 'pipe',
      maxBuffer: 64 * 1024 * 1024,
    })
  } catch (error) {
    const stderr = (error as { stderr?: Buffer }).stderr?.toString() ?? String(error)
    throw new Error(`could not build the sgx-app binaries:\n${stderr}`, { cause: error })
  }
}

function binary(name: Binary): string {
  return path.join(REPO_ROOT, 'target', 'debug', name)
}

/** A free TCP port on the loopback interface */
async function freePort(): Promise<number> {
  const server = net.createServer()
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(0, '127.0.0.1', () => resolve())
  })
  const address = server.address()
  await new Promise<void>((resolve) => server.close(() => resolve()))
  if (address === null || typeof address === 'string') throw new Error('could not allocate a port')
  return address.port
}

async function waitForPort(port: number, timeoutMs = 20_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const connected = await new Promise<boolean>((resolve) => {
      const socket = net.createConnection({ port, host: '127.0.0.1' }, () => {
        socket.destroy()
        resolve(true)
      })
      socket.once('error', () => resolve(false))
    })
    if (connected) return
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  throw new Error(`nothing is listening on 127.0.0.1:${port} after ${timeoutMs}ms`)
}

/** A request to `sgx-app`'s `0x03` command: verify this proof, then sign its statement */
export type VerifyAndSignRequest = {
  /** The serialized ProveKit verifier key (`verifier.pkv`) */
  verifierKey: Uint8Array
  /** The serialized ProveKit proof (`proof.np`) */
  proof: Uint8Array
  /** The proof's public inputs as concatenated 32-byte words */
  publicInputs: Uint8Array
}

/** What the enclave signed, and both signatures over it */
export type Attestation = {
  /** The statement the enclave signed: `domain || sha256(verifier key) || u32be count || public inputs` */
  message: Uint8Array
  mldsaSignature: Uint8Array
  ed25519Signature: Uint8Array
}

/** Length-prefixed blob framing on the enclave socket */
class Connection {
  private chunks: Buffer[] = []
  private length = 0
  private waiters: Array<() => void> = []
  private failure: Error | undefined

  private constructor(private readonly socket: net.Socket) {
    socket.on('data', (chunk: Buffer) => {
      this.chunks.push(chunk)
      this.length += chunk.length
      this.wake()
    })
    socket.on('error', (error) => {
      this.failure ??= error
      this.wake()
    })
    socket.on('close', () => {
      this.failure ??= new Error('the enclave closed the connection')
      this.wake()
    })
  }

  static async connect(port: number): Promise<Connection> {
    const socket = await new Promise<net.Socket>((resolve, reject) => {
      const connecting = net.createConnection({ port, host: '127.0.0.1' }, () => resolve(connecting))
      connecting.once('error', reject)
    })
    return new Connection(socket)
  }

  private wake(): void {
    const waiters = this.waiters
    this.waiters = []
    for (const waiter of waiters) waiter()
  }

  async read(length: number): Promise<Buffer> {
    while (this.length < length) {
      if (this.failure !== undefined) throw this.failure
      await new Promise<void>((resolve) => this.waiters.push(resolve))
    }
    const buffered = Buffer.concat(this.chunks)
    this.chunks = [buffered.subarray(length)]
    this.length = buffered.length - length
    return Buffer.from(buffered.subarray(0, length))
  }

  /** A `u32le` length and that many bytes, as a plain `Uint8Array` (not a `Buffer`) */
  async readBlob(): Promise<Uint8Array> {
    const length = (await this.read(4)).readUInt32LE(0)
    return new Uint8Array(await this.read(length))
  }

  write(byte: number): void {
    this.socket.write(Buffer.from([byte]))
  }

  async writeBlob(blob: Uint8Array): Promise<void> {
    const length = Buffer.alloc(4)
    length.writeUInt32LE(blob.length, 0)
    this.socket.write(Buffer.concat([length, Buffer.from(blob)]))
  }

  close(): void {
    this.socket.destroy()
  }
}

/**
 * A running enclave, with its host storage shim.
 *
 * Call `stop()` when done; the processes are killed either way, but leaving them
 * behind would leak ports and a mock enclave identity for the rest of the run.
 */
export class SgxApp {
  private stopped = false

  private constructor(
    readonly listenPort: number,
    /** The enclave's Ed25519 public key: the key the `TeeSender` logic sig pins */
    readonly ed25519PublicKey: Uint8Array,
    /** The enclave's ML-DSA-65 public key, for relying parties that check both halves */
    readonly mldsaPublicKey: Uint8Array,
    private readonly storage: ChildProcess,
    private readonly app: ChildProcess,
    private readonly output: () => string,
  ) {}

  /**
   * Start the host storage shim and the enclave.
   *
   * The sealed seed lives at `sealedStatePath`: delete the file to get a fresh
   * enclave identity, keep it to test that the identity survives a restart.
   */
  static async start(options: { sealedStatePath: string; workDir: string }): Promise<SgxApp> {
    fs.mkdirSync(path.dirname(options.sealedStatePath), { recursive: true })

    const logs: string[] = []
    const launch = (command: string, args: string[], env?: NodeJS.ProcessEnv) => {
      const child = spawn(command, args, {
        cwd: options.workDir,
        env: { ...process.env, ...env },
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const record = (chunk: Buffer) => logs.push(chunk.toString())
      child.stdout?.on('data', record)
      child.stderr?.on('data', record)
      child.on('error', (error) => logs.push(`spawn ${path.basename(command)}: ${error.message}`))
      return child
    }

    const storagePort = await freePort()
    const storage = launch(binary('storage-shim'), [
      '--listen',
      `127.0.0.1:${storagePort}`,
      '--file',
      options.sealedStatePath,
    ])

    const stopStorage = () => storage.kill()
    try {
      await waitForPort(storagePort)

      const listenPort = await freePort()
      const app = launch(binary('sgx-app'), [], {
        SGX_STORAGE_ADDR: `127.0.0.1:${storagePort}`,
        SGX_LISTEN_ADDR: `127.0.0.1:${listenPort}`,
      })

      try {
        await waitForPort(listenPort)

        const connection = await Connection.connect(listenPort)
        try {
          connection.write(0x01)
          const mldsaPublicKey = await connection.readBlob()
          const ed25519PublicKey = await connection.readBlob()
          return new SgxApp(
            listenPort,
            ed25519PublicKey,
            mldsaPublicKey,
            storage,
            app,
            () => logs.join(''),
          )
        } finally {
          connection.close()
        }
      } catch (error) {
        app.kill()
        throw new Error(`the enclave did not start:\n${logs.join('')}`, { cause: error })
      }
    } catch (error) {
      stopStorage()
      throw error
    }
  }

  /** Sign an arbitrary message with both keys. The enclave does this without verifying a proof. */
  async sign(message: Uint8Array): Promise<Omit<Attestation, 'message'>> {
    const connection = await Connection.connect(this.listenPort)
    try {
      connection.write(0x02)
      await connection.writeBlob(message)
      return {
        mldsaSignature: await connection.readBlob(),
        ed25519Signature: await connection.readBlob(),
      }
    } finally {
      connection.close()
    }
  }

  /**
   * Verify a ProveKit proof inside the enclave and sign the statement it proves.
   *
   * The enclave rejects a proof it cannot verify, or public inputs that do not
   * match the proof's, without signing anything.
   */
  async verifyAndSign(request: VerifyAndSignRequest): Promise<Attestation> {
    const connection = await Connection.connect(this.listenPort)
    try {
      connection.write(0x03)
      await connection.writeBlob(request.verifierKey)
      await connection.writeBlob(request.proof)
      await connection.writeBlob(request.publicInputs)

      const status = (await connection.read(1))[0]
      if (status === 0x00) {
        return {
          message: await connection.readBlob(),
          mldsaSignature: await connection.readBlob(),
          ed25519Signature: await connection.readBlob(),
        }
      }
      if (status === 0x01) {
        const reason = Buffer.from(await connection.readBlob()).toString('utf8')
        throw new Error(`the enclave rejected the proof: ${reason}`)
      }
      throw new Error(`unexpected enclave status 0x${status.toString(16)}:\n${this.output()}`)
    } finally {
      connection.close()
    }
  }

  /** Kill the enclave and its storage shim */
  stop(): void {
    if (this.stopped) return
    this.stopped = true
    this.app.kill()
    this.storage.kill()
  }
}

/** The ProveKit artifacts produced for one circuit */
export type ProveKitArtifacts = {
  /** The serialized verifier key the enclave must be given */
  verifierKey: Uint8Array
  /** The serialized proof the enclave must be given */
  proof: Uint8Array
  /** The proof's public inputs, as concatenated 32-byte words */
  publicInputs: Uint8Array
}

/**
 * Prove a circuit with ProveKit, the backend the enclave verifies.
 *
 * `proverToml` overrides the circuit's `Prover.toml` witness, which is what lets
 * a test prove the same statement the on-chain verifier is given.
 */
export function proveKitArtifacts(options: {
  package: string
  /** Where the prover and verifier keys are written */
  out: string
  proverToml?: string
}): ProveKitArtifacts {
  const args = ['--package', options.package, '--out', options.out]
  if (options.proverToml !== undefined) args.push('--prover-toml', options.proverToml)

  const stdout = execFileSync(binary('provekit-artifacts'), args, {
    cwd: REPO_ROOT,
    stdio: 'pipe',
    maxBuffer: 64 * 1024 * 1024,
  })
    .toString()
    .trim()
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .at(-1)
  if (stdout === undefined) throw new Error('provekit-artifacts printed nothing')

  const manifest = JSON.parse(stdout) as {
    verifierKey: string
    proof: string
    publicInputs: string
  }

  return {
    verifierKey: new Uint8Array(fs.readFileSync(manifest.verifierKey)),
    proof: new Uint8Array(fs.readFileSync(manifest.proof)),
    publicInputs: new Uint8Array(Buffer.from(manifest.publicInputs, 'hex')),
  }
}
