//! Local development stand-in for the host-side persistence service.
//!
//! An SGX enclave cannot write to the host filesystem directly, so `sgx-app`
//! talks to a tiny storage service over TCP: `0x01` loads the sealed blob and
//! `0x02` saves it. In production that service is the untrusted host process.
//! For local development and CI this binary provides the same protocol backed
//! by a file so the enclave app can run on a machine without SGX hardware.
//!
//! The blob is opaque to this process: it is the AES-GCM sealed seed, so
//! storing it in plaintext on the host is exactly the threat model.
//!
//! Usage:
//!   cargo run -p sgx-app --bin storage-shim -- [--listen ADDR] [--file PATH]

use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;

const DEFAULT_LISTEN: &str = "127.0.0.1:9100";
const DEFAULT_FILE: &str = ".sgx-sealed-state";
const CMD_LOAD: u8 = 0x01;
const CMD_SAVE: u8 = 0x02;

fn load(path: &PathBuf) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(blob) => Ok(Some(blob)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn save(path: &PathBuf, blob: &[u8]) -> io::Result<()> {
    // Write-then-rename so a crash cannot leave a truncated sealed blob behind.
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(blob)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn handle(mut s: TcpStream, path: &PathBuf) -> io::Result<()> {
    let mut cmd = [0u8; 1];
    s.read_exact(&mut cmd)?;

    match cmd[0] {
        CMD_LOAD => {
            let blob = load(path)?.unwrap_or_default();
            s.write_all(&(blob.len() as u32).to_le_bytes())?;
            s.write_all(&blob)?;
            eprintln!("load: {} bytes", blob.len());
        }
        CMD_SAVE => {
            let mut len_buf = [0u8; 4];
            s.read_exact(&mut len_buf)?;
            let mut blob = vec![0u8; u32::from_le_bytes(len_buf) as usize];
            s.read_exact(&mut blob)?;
            save(path, &blob)?;
            s.write_all(&[0x00])?;
            eprintln!("save: {} bytes", blob.len());
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown command 0x{other:02x}"),
            ))
        }
    }
    Ok(())
}

fn parse_args() -> io::Result<(String, PathBuf)> {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut file = PathBuf::from(DEFAULT_FILE);

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                listen = args.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--listen needs a value")
                })?
            }
            "--file" => {
                file = PathBuf::from(args.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--file needs a value")
                })?)
            }
            "-h" | "--help" => {
                println!("usage: storage-shim [--listen ADDR] [--file PATH]");
                std::process::exit(0);
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unexpected argument: {other}"),
                ))
            }
        }
    }
    Ok((listen, file))
}

fn main() -> io::Result<()> {
    let (listen, file) = parse_args()?;
    let listener = TcpListener::bind(&listen)?;
    println!(
        "host storage shim listening on {listen}, sealed state at {}",
        file.display()
    );

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = handle(s, &file) {
                    eprintln!("shim error: {e}");
                }
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}
