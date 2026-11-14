use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes128Gcm, Nonce,
};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey};
use ml_dsa::{
    signature::{Keypair, Signer},
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, B32,
};
use sha2::{Digest, Sha512};
use std::convert::TryInto;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};

mod provekit;
use provekit::{verify_and_encode, MAX_PROOF_LEN, MAX_PUBLIC_INPUTS_LEN, MAX_VERIFIER_KEY_LEN};

const DEFAULT_STORAGE_ADDR: &str = "127.0.0.1:9100"; // Host persistence shim
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1:8080"; // Client signing socket
const HEADER_LEN: usize = 82; // 16 cpusvn + 2 isvsvn + 32 keyid + 16 attr + 4 misc + 12 nonce
const MAX_SEALED_BLOB_LEN: usize = HEADER_LEN + 32 + 16; // seed + AES-GCM tag
const MAX_SIGN_MESSAGE_LEN: usize = 1_048_576;

/// Hardware security metadata recorded when sealing and verified on unseal.
#[derive(Clone, Debug)]
pub struct EnclaveIdentity {
    pub cpusvn: [u8; 16],
    pub isvsvn: u16,
    pub attributes: [u8; 16],
    pub miscselect: u32,
}

/// Abstracts SGX CPU instructions so the exact same sealing & signing logic
/// compiles and runs both inside real SGX silicon and in local host tests.
pub trait SgxHardware {
    /// Returns current CPU microcode SVN and enclave build identity (`EREPORT` to self).
    fn self_identity(&self) -> EnclaveIdentity;

    /// Fills `buf` with cryptographically secure hardware entropy (`RDRAND`).
    fn fill_random(&self, buf: &mut [u8]) -> io::Result<()>;

    /// Derives a 128-bit symmetric key bound strictly to `MRENCLAVE` (`ENCLU[EGETKEY]`).
    fn egetkey_mrenclave(&self, id: &EnclaveIdentity, keyid: &[u8; 32]) -> io::Result<[u8; 16]>;
}

// ============================================================================
// 1. REAL INTEL SGX HARDWARE BACKEND (`--target x86_64-fortanix-unknown-sgx`)
// ============================================================================
#[cfg(target_env = "sgx")]
pub struct RealSgxHardware;

#[cfg(target_env = "sgx")]
impl SgxHardware for RealSgxHardware {
    fn self_identity(&self) -> EnclaveIdentity {
        let me = sgx_isa::Report::for_self();
        let mut attributes = [0u8; 16];
        attributes.copy_from_slice(me.attributes.as_ref());
        EnclaveIdentity {
            cpusvn: me.cpusvn,
            isvsvn: me.isvsvn,
            attributes,
            miscselect: me.miscselect.bits(),
        }
    }

    fn fill_random(&self, buf: &mut [u8]) -> io::Result<()> {
        for chunk in buf.chunks_mut(8) {
            let mut v = 0u64;
            unsafe { while core::arch::x86_64::_rdrand64_step(&mut v) != 1 {} }
            chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }

    fn egetkey_mrenclave(&self, id: &EnclaveIdentity, keyid: &[u8; 32]) -> io::Result<[u8; 16]> {
        let mut req = sgx_isa::Keyrequest::default();
        req.keyname = sgx_isa::Keyname::Seal as u16;
        // Bind strictly to THIS exact binary's SHA-256 MRENCLAVE hash
        req.keypolicy = sgx_isa::Keypolicy::MRENCLAVE;
        req.cpusvn = id.cpusvn;
        req.isvsvn = id.isvsvn;
        req.keyid = *keyid;
        // The SDM treats a bit set in ATTRIBUTEMASK as "not compared", so
        // `!0` derives the same key in DEBUG and production enclaves. Clear the
        // DEBUG (bit 1) and MODE64BIT (bit 2) bits so both are folded into the
        // seal key and a debug enclave cannot unseal production data.
        req.attributemask = !((1 << 1) | (1 << 2));
        req.miscmask = !0;

        req.egetkey().map_err(|e| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("ENCLU[EGETKEY] failed: {e:?}"),
            )
        })
    }
}

// ============================================================================
// 2. SOFTWARE EMULATOR BACKEND (Local dev / CI without SGX hardware)
// ============================================================================
#[cfg(not(target_env = "sgx"))]
pub struct MockSgxHardware {
    pub mock_cpu_fuse: [u8; 32],
    pub mock_mrenclave: [u8; 32],
    pub current_cpusvn: [u8; 16],
    pub current_isvsvn: u16,
}

#[cfg(not(target_env = "sgx"))]
impl Default for MockSgxHardware {
    fn default() -> Self {
        Self {
            mock_cpu_fuse: [0x11; 32],
            mock_mrenclave: [0x22; 32],
            current_cpusvn: [0x01; 16],
            current_isvsvn: 1,
        }
    }
}

#[cfg(not(target_env = "sgx"))]
impl SgxHardware for MockSgxHardware {
    fn self_identity(&self) -> EnclaveIdentity {
        EnclaveIdentity {
            cpusvn: self.current_cpusvn,
            isvsvn: self.current_isvsvn,
            attributes: [0x04; 16], // Simulated 64-bit non-DEBUG enclave
            miscselect: 0,
        }
    }

    fn fill_random(&self, buf: &mut [u8]) -> io::Result<()> {
        getrandom::getrandom(buf).map_err(|e| io::Error::other(e.to_string()))
    }

    fn egetkey_mrenclave(&self, id: &EnclaveIdentity, keyid: &[u8; 32]) -> io::Result<[u8; 16]> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        // Enforce SGX hardware rule: cannot derive keys for a FUTURE CPUSVN or ISVSVN
        if id.cpusvn > self.current_cpusvn || id.isvsvn > self.current_isvsvn {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Mock EGETKEY rejected future CPUSVN/ISVSVN",
            ));
        }

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.mock_cpu_fuse).unwrap();
        mac.update(&self.mock_mrenclave);
        mac.update(&id.cpusvn);
        mac.update(&id.isvsvn.to_le_bytes());
        mac.update(&id.attributes);
        mac.update(&id.miscselect.to_le_bytes());
        mac.update(keyid);

        let full = mac.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        Ok(out)
    }
}

// ============================================================================
// 3. SEALING, UNSEALING & HYBRID ML-DSA-65 + ED25519 KEY LIFECYCLE
// ============================================================================
struct SealHeader {
    identity: EnclaveIdentity,
    keyid: [u8; 32],
    nonce: [u8; 12],
}

impl SealHeader {
    fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..16].copy_from_slice(&self.identity.cpusvn);
        out[16..18].copy_from_slice(&self.identity.isvsvn.to_le_bytes());
        out[18..50].copy_from_slice(&self.keyid);
        out[50..66].copy_from_slice(&self.identity.attributes);
        out[66..70].copy_from_slice(&self.identity.miscselect.to_le_bytes());
        out[70..82].copy_from_slice(&self.nonce);
        out
    }

    fn from_bytes(b: &[u8; HEADER_LEN]) -> Self {
        Self {
            identity: EnclaveIdentity {
                cpusvn: b[0..16].try_into().unwrap(),
                isvsvn: u16::from_le_bytes(b[16..18].try_into().unwrap()),
                attributes: b[50..66].try_into().unwrap(),
                miscselect: u32::from_le_bytes(b[66..70].try_into().unwrap()),
            },
            keyid: b[18..50].try_into().unwrap(),
            nonce: b[70..82].try_into().unwrap(),
        }
    }
}

pub fn seal_seed<H: SgxHardware>(hw: &H, seed: &[u8; 32]) -> io::Result<Vec<u8>> {
    let mut rand = [0u8; 44];
    hw.fill_random(&mut rand)?;

    let header = SealHeader {
        identity: hw.self_identity(),
        keyid: rand[0..32].try_into().unwrap(),
        nonce: rand[32..44].try_into().unwrap(),
    };

    let key = hw.egetkey_mrenclave(&header.identity, &header.keyid)?;
    let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
    let aad = header.to_bytes();

    let ct = cipher
        .encrypt(
            Nonce::from_slice(&header.nonce),
            Payload {
                msg: seed,
                aad: &aad,
            },
        )
        .map_err(|_| io::Error::other("AES-GCM encrypt failed"))?;

    let mut blob = Vec::with_capacity(HEADER_LEN + ct.len());
    blob.extend_from_slice(&aad);
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Returns `(seed, needs_reseal)` where `needs_reseal` is true after a CPU microcode (`CPUSVN`) update.
pub fn unseal_seed<H: SgxHardware>(hw: &H, blob: &[u8]) -> io::Result<([u8; 32], bool)> {
    if blob.len() < HEADER_LEN + 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated blob"));
    }
    let aad: &[u8; HEADER_LEN] = blob[..HEADER_LEN].try_into().unwrap();
    let header = SealHeader::from_bytes(aad);

    let key = hw.egetkey_mrenclave(&header.identity, &header.keyid)?;
    let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&header.nonce),
            Payload {
                msg: &blob[HEADER_LEN..],
                aad,
            },
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unseal failed: binary modified (MRENCLAVE mismatch) or blob corrupted",
            )
        })?;

    let seed: [u8; 32] = pt
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid seed length"))?;

    let current = hw.self_identity();
    let needs_reseal = header.identity.cpusvn != current.cpusvn;
    Ok((seed, needs_reseal))
}

fn load_from_host(addr: &str) -> io::Result<Option<Vec<u8>>> {
    let mut s = TcpStream::connect(addr)?;
    s.write_all(&[0x01])?;
    let mut len_buf = [0u8; 4];
    s.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(None);
    }
    // The host is untrusted: refuse absurd allocations before reading the blob.
    if len > MAX_SEALED_BLOB_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sealed blob from host is too large",
        ));
    }
    let mut data = vec![0u8; len];
    s.read_exact(&mut data)?;
    Ok(Some(data))
}

fn save_to_host(addr: &str, blob: &[u8]) -> io::Result<()> {
    let mut s = TcpStream::connect(addr)?;
    s.write_all(&[0x02])?;
    s.write_all(&(blob.len() as u32).to_le_bytes())?;
    s.write_all(blob)?;
    let mut ack = [0u8; 1];
    s.read_exact(&mut ack)?;
    Ok(())
}

/// The enclave's hybrid signing identity: a post-quantum ML-DSA-65 key and a
/// classical Ed25519 key (also directly usable as an Algorand account key).
/// Both are derived from the single sealed 32-byte master seed.
pub struct HybridKeypair {
    mldsa: SigningKey<MlDsa65>,
    ed25519: Ed25519SigningKey,
}

/// The two public keys handed to clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {
    pub mldsa: EncodedVerifyingKey<MlDsa65>,
    pub ed25519: [u8; 32],
}

/// The two signatures over the same message. A relying party gets hybrid
/// security only if it verifies **both**; either one alone is forgeable as soon
/// as its hardness assumption breaks.
pub struct HybridSignature {
    pub mldsa: EncodedSignature<MlDsa65>,
    pub ed25519: [u8; 64],
}

impl HybridKeypair {
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            mldsa: self.mldsa.verifying_key().encode(),
            ed25519: self.ed25519.verifying_key().to_bytes(),
        }
    }

    /// Signs the same bytes with both keys. The message is signed verbatim:
    /// no extra prefix is added, so the Ed25519 half can also authorize an
    /// Algorand transaction payload.
    pub fn sign(&self, msg: &[u8]) -> HybridSignature {
        let mldsa: Signature<MlDsa65> = self.mldsa.sign(msg);
        HybridSignature {
            mldsa: mldsa.encode(),
            ed25519: self.ed25519.sign(msg).to_bytes(),
        }
    }
}

/// Domain-separation labels for the two halves of the hybrid identity.
const MLDSA_SEED_LABEL: &[u8] = b"pq-privacy/sgx-app/mldsa65/v1";
const ED25519_SEED_LABEL: &[u8] = b"pq-privacy/sgx-app/ed25519/v1";

/// Expands one scheme seed from the sealed master seed.
///
/// Both private keys are independent derivations of the single sealed secret,
/// so neither is the master seed itself and neither reveals the other.
fn derive_seed(label: &[u8], master: &[u8; 32]) -> [u8; 32] {
    let digest = Sha512::new()
        .chain_update(label)
        .chain_update(master)
        .finalize();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&digest[..32]);
    seed
}

pub fn load_or_create_keypair<H: SgxHardware>(
    hw: &H,
    storage_addr: &str,
) -> io::Result<HybridKeypair> {
    let seed = match load_from_host(storage_addr)? {
        Some(blob) => {
            let (seed, needs_reseal) = unseal_seed(hw, &blob)?;
            if needs_reseal {
                save_to_host(storage_addr, &seal_seed(hw, &seed)?)?;
            }
            seed
        }
        None => {
            let mut seed = [0u8; 32];
            hw.fill_random(&mut seed)?;
            save_to_host(storage_addr, &seal_seed(hw, &seed)?)?;
            seed
        }
    };

    Ok(HybridKeypair {
        mldsa: SigningKey::<MlDsa65>::from_seed(&B32::from(derive_seed(MLDSA_SEED_LABEL, &seed))),
        ed25519: Ed25519SigningKey::from_bytes(&derive_seed(ED25519_SEED_LABEL, &seed)),
    })
}

// ============================================================================
// 4. TCP SIGNING SERVER
// ============================================================================
//
// 0x01                     -> [u32 len][ML-DSA-65 vk] [u32 len][Ed25519 vk]
// 0x02 [u32 len][message]  -> [u32 len][ML-DSA-65 sig] [u32 len][Ed25519 sig]
// 0x03 [u32 len][verifier.pkv] [u32 len][proof.np] [u32 len][public inputs]
//                          -> [u8 status]
//                             status 0x00: [u32 len][signed message]
//                                          [u32 len][ML-DSA-65 sig]
//                                          [u32 len][Ed25519 sig]
//                             status 0x01: [u32 len][error string]

fn write_blob(stream: &mut TcpStream, blob: &[u8]) -> io::Result<()> {
    stream.write_all(&(blob.len() as u32).to_le_bytes())?;
    stream.write_all(blob)
}

/// Read one length-prefixed blob, refusing to allocate more than `max` bytes.
fn read_blob(stream: &mut TcpStream, max: usize, what: &str) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{what} too large ({len} bytes, maximum {max})"),
        ));
    }

    let mut blob = vec![0u8; len];
    stream.read_exact(&mut blob)?;
    Ok(blob)
}

pub fn handle_client(mut stream: TcpStream, keys: &HybridKeypair) -> io::Result<()> {
    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd)?;

    match cmd[0] {
        0x01 => {
            let pk = keys.public_key();
            write_blob(&mut stream, pk.mldsa.as_slice())?;
            write_blob(&mut stream, &pk.ed25519)?;
        }
        0x02 => {
            // Read [u32 len][msg] (capped at 1 MB) and return both signatures.
            let msg = read_blob(&mut stream, MAX_SIGN_MESSAGE_LEN, "message")?;

            let sig = keys.sign(&msg);
            write_blob(&mut stream, sig.mldsa.as_slice())?;
            write_blob(&mut stream, &sig.ed25519)?;
        }
        0x03 => {
            let verifier_key = read_blob(&mut stream, MAX_VERIFIER_KEY_LEN, "verifier key")?;
            let proof = read_blob(&mut stream, MAX_PROOF_LEN, "proof")?;
            let public_inputs = read_blob(&mut stream, MAX_PUBLIC_INPUTS_LEN, "public inputs")?;

            match verify_and_encode(&verifier_key, &proof, &public_inputs) {
                Ok(message) => {
                    stream.write_all(&[0x00])?;
                    write_blob(&mut stream, &message)?;
                    let sig = keys.sign(&message);
                    write_blob(&mut stream, sig.mldsa.as_slice())?;
                    write_blob(&mut stream, &sig.ed25519)?;
                }
                Err(error) => {
                    stream.write_all(&[0x01])?;
                    write_blob(&mut stream, format!("{error:#}").as_bytes())?;
                }
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown command",
            ))
        }
    }
    Ok(())
}

/// Loads (or creates and seals) the enclave signing keys, then serves the
/// `0x01` (public keys), `0x02` (sign) and `0x03` (verify proof + sign)
/// commands until the listener fails.
pub fn run_server<H: SgxHardware>(hw: &H, storage_addr: &str, listen_addr: &str) -> io::Result<()> {
    let keys = load_or_create_keypair(hw, storage_addr)?;

    let listener = TcpListener::bind(listen_addr)?;
    println!("hybrid ML-DSA-65 + Ed25519 signing server listening on {listen_addr}");
    println!("storage shim: {storage_addr}");

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = handle_client(s, &keys) {
                    eprintln!("client error: {e}");
                }
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

fn addr_from_env(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_string())
}

fn main() -> io::Result<()> {
    #[cfg(target_env = "sgx")]
    let hw = RealSgxHardware;

    #[cfg(not(target_env = "sgx"))]
    let hw = MockSgxHardware::default();

    let storage_addr = addr_from_env("SGX_STORAGE_ADDR", DEFAULT_STORAGE_ADDR);
    let listen_addr = addr_from_env("SGX_LISTEN_ADDR", DEFAULT_LISTEN_ADDR);

    run_server(&hw, &storage_addr, &listen_addr)
}

// ============================================================================
// 5. UNIT TESTS (Run via `cargo test` on any non-SGX machine)
// ============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{
        Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519VerifyingKey,
    };
    use ml_dsa::{
        signature::Verifier, EncodedSignature, EncodedVerifyingKey as EncodedVk, VerifyingKey,
    };
    use sha2::Sha256;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// In-memory implementation of the host persistence shim protocol
    /// (`0x01` = load, `0x02` = save).
    fn spawn_storage(store: Arc<Mutex<Option<Vec<u8>>>>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut s = match stream {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                let store = Arc::clone(&store);
                thread::spawn(move || {
                    let mut cmd = [0u8; 1];
                    if s.read_exact(&mut cmd).is_err() {
                        return;
                    }
                    match cmd[0] {
                        0x01 => {
                            let guard = store.lock().unwrap();
                            let blob = guard.as_deref().unwrap_or(&[]);
                            s.write_all(&(blob.len() as u32).to_le_bytes()).unwrap();
                            s.write_all(blob).unwrap();
                        }
                        0x02 => {
                            let mut len_buf = [0u8; 4];
                            s.read_exact(&mut len_buf).unwrap();
                            let mut blob = vec![0u8; u32::from_le_bytes(len_buf) as usize];
                            s.read_exact(&mut blob).unwrap();
                            *store.lock().unwrap() = Some(blob);
                            s.write_all(&[0x00]).unwrap();
                        }
                        _ => {}
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn test_reboot_microcode_upgrade_and_tamper_rejection() {
        let mut hw = MockSgxHardware::default();
        let original_seed = [0x5Au8; 32];

        // 1. Seal on initial boot (CPUSVN = 0x01)
        let blob = seal_seed(&hw, &original_seed).expect("initial seal failed");

        // 2. Normal reboot with identical binary & CPUSVN
        let (recovered, needs_reseal) = unseal_seed(&hw, &blob).expect("reboot unseal failed");
        assert_eq!(recovered, original_seed);
        assert!(!needs_reseal);

        // 3. Simulate CPU microcode update (CPUSVN bumps 0x01 -> 0x02)
        hw.current_cpusvn = [0x02; 16];
        let (recovered_after_ucode, needs_reseal) =
            unseal_seed(&hw, &blob).expect("post-microcode unseal failed");
        assert_eq!(recovered_after_ucode, original_seed);
        assert!(needs_reseal, "should flag reseal after CPUSVN bump");

        // 4. Simulate modified enclave binary (MRENCLAVE changes) -> MUST fail
        hw.mock_mrenclave = [0x99; 32];
        assert!(
            unseal_seed(&hw, &blob).is_err(),
            "modified binary must not unseal MRENCLAVE-bound key"
        );
    }

    #[test]
    fn test_tampered_blob_is_rejected() {
        let hw = MockSgxHardware::default();
        let blob = seal_seed(&hw, &[0x42; 32]).unwrap();

        // The seal header is authenticated as AES-GCM AAD, so corrupting any
        // header byte (here the CPUSVN) must fail authentication.
        let mut tampered_header = blob.clone();
        tampered_header[0] ^= 0xFF;
        assert!(unseal_seed(&hw, &tampered_header).is_err());

        // Corrupting the ciphertext tag/body must fail as well.
        let mut tampered_body = blob.clone();
        let last = tampered_body.len() - 1;
        tampered_body[last] ^= 0xFF;
        assert!(unseal_seed(&hw, &tampered_body).is_err());
    }

    fn read_blob(s: &mut TcpStream) -> Vec<u8> {
        let mut len_buf = [0u8; 4];
        s.read_exact(&mut len_buf).unwrap();
        let mut buf = vec![0u8; u32::from_le_bytes(len_buf) as usize];
        s.read_exact(&mut buf).unwrap();
        buf
    }

    #[test]
    fn test_keypair_persists_across_restarts() {
        let store = Arc::new(Mutex::new(None));
        let addr = spawn_storage(Arc::clone(&store));
        let hw = MockSgxHardware::default();

        let keys1 = load_or_create_keypair(&hw, &addr).expect("first boot");
        let keys2 = load_or_create_keypair(&hw, &addr).expect("second boot");

        assert_eq!(keys1.public_key(), keys2.public_key());
        // Both schemes sign deterministically, so the restored keys sign identically.
        let sig1 = keys1.sign(b"persisted");
        let sig2 = keys2.sign(b"persisted");
        assert_eq!(sig1.mldsa, sig2.mldsa);
        assert_eq!(sig1.ed25519, sig2.ed25519);
        assert!(
            store.lock().unwrap().is_some(),
            "sealed seed must be written back to host storage"
        );
    }

    #[test]
    fn test_scheme_seeds_are_domain_separated() {
        let master = [0x7Bu8; 32];
        let mldsa = derive_seed(MLDSA_SEED_LABEL, &master);
        let ed25519 = derive_seed(ED25519_SEED_LABEL, &master);

        assert_ne!(mldsa, master, "ML-DSA seed must not be the master seed");
        assert_ne!(ed25519, master, "Ed25519 seed must not be the master seed");
        assert_ne!(mldsa, ed25519, "scheme seeds must be independent");
        assert_eq!(mldsa, derive_seed(MLDSA_SEED_LABEL, &master));
        assert_eq!(ed25519, derive_seed(ED25519_SEED_LABEL, &master));
        assert_ne!(mldsa, derive_seed(MLDSA_SEED_LABEL, &[0x7Cu8; 32]));
    }

    #[test]
    fn test_signing_socket_vk_and_sign() {
        let keys = HybridKeypair {
            mldsa: SigningKey::<MlDsa65>::from_seed(&B32::from([0x11u8; 32])),
            ed25519: Ed25519SigningKey::from_bytes(&[0x22u8; 32]),
        };
        let expected = keys.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let _ = handle_client(stream, &keys);
            }
        });

        // 0x01: fetch both public verifying keys.
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&[0x01]).unwrap();
        let mldsa_vk = read_blob(&mut s);
        let ed25519_vk = read_blob(&mut s);
        assert_eq!(mldsa_vk, expected.mldsa.as_slice());
        assert_eq!(mldsa_vk.len(), 1952);
        assert_eq!(ed25519_vk, expected.ed25519);

        // 0x02: sign a message with both keys.
        let msg = b"transaction digest";
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&[0x02]).unwrap();
        s.write_all(&(msg.len() as u32).to_le_bytes()).unwrap();
        s.write_all(msg).unwrap();
        let mldsa_sig = read_blob(&mut s);
        let ed25519_sig = read_blob(&mut s);
        assert_eq!(mldsa_sig.len(), 3309);
        assert_eq!(ed25519_sig.len(), 64);

        // ML-DSA-65 half.
        let enc_vk = EncodedVk::<MlDsa65>::try_from(mldsa_vk.as_slice()).unwrap();
        let remote_vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        let enc_sig = EncodedSignature::<MlDsa65>::try_from(mldsa_sig.as_slice()).unwrap();
        let sig = Signature::<MlDsa65>::decode(&enc_sig).unwrap();
        remote_vk
            .verify(msg, &sig)
            .expect("ML-DSA-65 signature must verify");
        assert!(remote_vk.verify(b"other message", &sig).is_err());

        // Ed25519 half.
        let vk_bytes: [u8; 32] = ed25519_vk.as_slice().try_into().unwrap();
        let remote_ed_vk = Ed25519VerifyingKey::from_bytes(&vk_bytes).unwrap();
        let ed_sig_bytes: [u8; 64] = ed25519_sig.as_slice().try_into().unwrap();
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_bytes);
        remote_ed_vk
            .verify(msg, &ed_sig)
            .expect("Ed25519 signature must verify");
        assert!(remote_ed_vk.verify(b"other message", &ed_sig).is_err());
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn provekit_request(
        addr: std::net::SocketAddr,
        verifier_key: &[u8],
        proof: &[u8],
        public_inputs: &[u8],
    ) -> (u8, Vec<Vec<u8>>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&[0x03]).unwrap();
        write_blob(&mut s, verifier_key).unwrap();
        write_blob(&mut s, proof).unwrap();
        write_blob(&mut s, public_inputs).unwrap();

        let mut status = [0u8; 1];
        s.read_exact(&mut status).unwrap();
        let blobs = match status[0] {
            0x00 => vec![read_blob(&mut s), read_blob(&mut s), read_blob(&mut s)],
            0x01 => vec![read_blob(&mut s)],
            other => panic!("unexpected status 0x{other:02x}"),
        };
        (status[0], blobs)
    }

    #[test]
    #[ignore = "requires provekit-cli and nargo; run `mise run test:sgx:provekit`"]
    fn test_provekit_verify_then_sign_socket() {
        use proving::{Backend, BackendKind};

        // Generate one real deposit proof and its verifier key.
        let out_dir = std::env::temp_dir().join(format!(
            "pq-privacy-sgx-app-provekit-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&out_dir);
        std::fs::create_dir_all(&out_dir).unwrap();

        let backend = Backend::from_kind(BackendKind::ProveKit)
            .expect("ProveKit backend")
            .with_out_dir(out_dir.clone());
        let package = backend.find_package("deposit").expect("deposit package");
        let artifacts = backend.prove(&package, None).expect("proving deposit");

        let verifier_key = std::fs::read(&artifacts.vk).unwrap();
        let proof = std::fs::read(&artifacts.proof).unwrap();
        let words = backend.public_inputs(&artifacts).unwrap();
        let public_inputs: Vec<u8> = words.iter().flat_map(|word| word.iter().copied()).collect();

        let keys = HybridKeypair {
            mldsa: SigningKey::<MlDsa65>::from_seed(&B32::from([0x33u8; 32])),
            ed25519: Ed25519SigningKey::from_bytes(&[0x44u8; 32]),
        };
        let expected = keys.public_key();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                if let Err(error) = handle_client(stream, &keys) {
                    eprintln!("test server error: {error}");
                }
            }
        });

        // A valid proof, matching public inputs, and the matching key are accepted and signed.
        let (status, blobs) = provekit_request(addr, &verifier_key, &proof, &public_inputs);
        assert_eq!(status, 0x00, "valid proof rejected: {blobs:?}");
        let message = &blobs[0];
        let mldsa_sig = &blobs[1];
        let ed25519_sig = &blobs[2];

        assert!(message.starts_with(provekit::MESSAGE_DOMAIN));
        assert!(
            contains(message, &Sha256::digest(&verifier_key)),
            "message must bind the verifier key digest"
        );
        assert!(
            contains(message, &public_inputs),
            "message must bind the public inputs"
        );
        assert!(
            !contains(message, &proof),
            "message must not contain the proof or any private witness data"
        );

        // Both signature halves cover the returned message.
        let enc_vk = EncodedVk::<MlDsa65>::try_from(expected.mldsa.as_slice()).unwrap();
        let remote_vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        let enc_sig = EncodedSignature::<MlDsa65>::try_from(mldsa_sig.as_slice()).unwrap();
        let sig = Signature::<MlDsa65>::decode(&enc_sig).unwrap();
        remote_vk
            .verify(message, &sig)
            .expect("ML-DSA-65 signature over the returned message");

        let vk_bytes: [u8; 32] = expected.ed25519;
        let remote_ed_vk = Ed25519VerifyingKey::from_bytes(&vk_bytes).unwrap();
        let ed_sig_bytes: [u8; 64] = ed25519_sig.as_slice().try_into().unwrap();
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_bytes);
        remote_ed_vk
            .verify(message, &ed_sig)
            .expect("Ed25519 signature over the returned message");

        // Public inputs the proof did not authorize are rejected.
        let mut wrong_inputs = public_inputs.clone();
        wrong_inputs[0] ^= 0x01;
        let (status, blobs) = provekit_request(addr, &verifier_key, &proof, &wrong_inputs);
        assert_eq!(status, 0x01, "tampered public inputs were accepted");
        assert!(
            String::from_utf8_lossy(&blobs[0]).contains("does not match"),
            "unexpected rejection reason: {}",
            String::from_utf8_lossy(&blobs[0])
        );

        // A proof that no longer verifies is rejected.
        let mut tampered_proof = proof.clone();
        let middle = tampered_proof.len() / 2;
        tampered_proof[middle] ^= 0x01;
        let (status, _) = provekit_request(addr, &verifier_key, &tampered_proof, &public_inputs);
        assert_eq!(status, 0x01, "tampered proof was accepted");

        // A verifier key that does not match the proof is rejected.
        let mut wrong_key = verifier_key.clone();
        let middle = wrong_key.len() / 2;
        wrong_key[middle] ^= 0x01;
        let (status, _) = provekit_request(addr, &wrong_key, &proof, &public_inputs);
        assert_eq!(status, 0x01, "wrong verifier key was accepted");

        let _ = std::fs::remove_dir_all(&out_dir);
    }
}
