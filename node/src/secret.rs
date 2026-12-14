//! Secrets at rest: operator signing keys, the registry key's shares, kept
//! template shares and the epoch's shuffled shares.
//!
//! With `NJD_PASSPHRASE_FILE` set (a file holding the node's passphrase,
//! for example a systemd credential), every secret file is written sealed:
//! `"NJDSEAL1" ‖ salt (16) ‖ nonce (12) ‖ ChaCha20-Poly1305(contents)`, the
//! key drawn from the passphrase with scrypt (2¹⁵, 8, 1) and the magic and
//! salt bound as associated data. Unsealed files still read, so a node can
//! move over with `njd-node seal-secrets`. A sealed file without the
//! passphrase is an error, never silently skipped.
//!
//! In memory the passphrase, derived keys and every secret file's bytes
//! are wiped when dropped (`zeroize`), and so are the signing key and the
//! registry key's share. Values computed during a job are not wiped one by
//! one; they live only for the job.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;
use zeroize::Zeroizing;

type Res<T> = Result<T, String>;

const MAGIC: &[u8; 8] = b"NJDSEAL1";
const HEADER: usize = 8 + 16 + 12;

/// The node's passphrase, if it has one.
fn passphrase() -> Res<Option<Zeroizing<Vec<u8>>>> {
    let Some(path) = std::env::var_os("NJD_PASSPHRASE_FILE") else {
        return Ok(None);
    };
    let mut b = Zeroizing::new(fs::read(&path).map_err(|e| format!("NJD_PASSPHRASE_FILE: {e}"))?);
    while b.last().is_some_and(|c| *c == b'\n' || *c == b'\r') {
        b.pop();
    }
    if b.len() < 12 {
        return Err("NJD_PASSPHRASE_FILE: a passphrase is at least 12 bytes".into());
    }
    Ok(Some(b))
}

pub fn sealing() -> bool {
    std::env::var_os("NJD_PASSPHRASE_FILE").is_some()
}

/// The key for `salt`, derived once per process.
fn key_for(salt: &[u8; 16]) -> Res<Zeroizing<[u8; 32]>> {
    static KEYS: OnceLock<Mutex<HashMap<[u8; 16], Zeroizing<[u8; 32]>>>> = OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    if let Some(k) = keys.lock().unwrap().get(salt) {
        return Ok(k.clone());
    }
    let pass = passphrase()?.ok_or("this file is sealed: set NJD_PASSPHRASE_FILE")?;
    let mut k = Zeroizing::new([0u8; 32]);
    let params = scrypt::Params::new(15, 8, 1, 32).map_err(|e| e.to_string())?;
    scrypt::scrypt(&pass, salt, &params, k.as_mut()).map_err(|e| e.to_string())?;
    keys.lock().unwrap().insert(*salt, k.clone());
    Ok(k)
}

/// A salt for files this process writes (one scrypt per process).
pub fn process_salt() -> [u8; 16] {
    static SALT: OnceLock<[u8; 16]> = OnceLock::new();
    *SALT.get_or_init(|| {
        let mut s = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut s);
        s
    })
}

pub fn is_sealed(data: &[u8]) -> bool {
    data.len() >= HEADER + 16 && &data[..8] == MAGIC
}

/// Seal `plain` under the passphrase, with `salt`.
pub fn seal(plain: &[u8], salt: &[u8; 16]) -> Res<Vec<u8>> {
    let key = key_for(salt)?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(salt);
    out.extend_from_slice(&nonce);
    let aad = out[..24].to_vec();
    let ct = ChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| "sealing failed")?;
    out.extend(ct);
    Ok(out)
}

/// The contents of a secret file's bytes: opened if sealed, as they are if not.
pub fn open(data: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    if !is_sealed(data) {
        return Ok(Zeroizing::new(data.to_vec()));
    }
    let salt: [u8; 16] = data[8..24].try_into().unwrap();
    let nonce: [u8; 12] = data[24..36].try_into().unwrap();
    let key = key_for(&salt)?;
    ChaCha20Poly1305::new(key.as_ref().into())
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &data[HEADER..],
                aad: &data[..24],
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "a sealed file didn't open: wrong passphrase, or the file was altered".into())
}

/// Read a secret file.
pub fn read(p: &Path) -> Res<Zeroizing<Vec<u8>>> {
    let b = Zeroizing::new(fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?);
    open(&b).map_err(|e| format!("{}: {e}", p.display()))
}

/// Write a secret file, created with mode 0600 (written to a temporary
/// file and renamed), sealed with `salt` when the node has a passphrase.
pub fn write(p: &Path, plain: &[u8], salt: &[u8; 16]) -> Res<()> {
    let data = if sealing() {
        seal(plain, salt)?
    } else {
        plain.to_vec()
    };
    write_0600(p, &data)
}

/// Write a file whose secret parts are already sealed (a key file: JSON,
/// so scripts can read its public key), mode 0600.
pub fn write_0600(p: &Path, data: &[u8]) -> Res<()> {
    let name = p
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("a secret file needs a name")?;
    let tmp = p.with_file_name(format!(".{name}.tmp"));
    {
        let mut o = fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&data)
            .and_then(|_| f.sync_all())
            .map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, p).map_err(|e| e.to_string())?;
    sync_dir(p)
}

/// Make a rename or new file in `p`'s directory durable.
pub fn sync_dir(p: &Path) -> Res<()> {
    #[cfg(unix)]
    {
        let dir = match p.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        fs::File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_files_open_only_with_the_passphrase_and_unaltered() {
        let d = std::env::temp_dir().join(format!("njd-secret-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let pass = d.join("pass");
        fs::write(&pass, "correct horse battery staple\n").unwrap();
        // SAFETY of the test: no other test in this binary reads this variable.
        unsafe { std::env::set_var("NJD_PASSPHRASE_FILE", &pass) };
        let f = d.join("share.bin");
        write(&f, b"the registry key's share", &process_salt()).unwrap();
        let raw = fs::read(&f).unwrap();
        assert!(
            is_sealed(&raw) && !raw.windows(8).any(|w| w == b"registry"),
            "nothing readable on disk"
        );
        assert_eq!(read(&f).unwrap().as_slice(), b"the registry key's share");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let mut bad = raw.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&bad).is_err(), "altered");
        // Another passphrase (a fresh salt, so no cached key).
        fs::write(&pass, "another passphrase entirely").unwrap();
        let other_salt = [9u8; 16];
        let mut wrong = raw.clone();
        wrong[8..24].copy_from_slice(&other_salt);
        assert!(open(&wrong).is_err(), "the salt is bound");
        // A key file stays JSON: only its secret is sealed.
        let kf = d.join("key.json");
        let k = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let sealed = seal(&k.to_bytes(), &process_salt()).unwrap();
        write_0600(
            &kf,
            serde_json::json!({"public": "ab", "sealed": hex::encode(&sealed)})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&fs::read(&kf).unwrap()).unwrap();
        assert_eq!(
            open(&hex::decode(v["sealed"].as_str().unwrap()).unwrap())
                .unwrap()
                .as_slice(),
            &k.to_bytes()
        );
        // Unsealed files still read.
        assert_eq!(open(b"plain").unwrap().as_slice(), b"plain");
        unsafe { std::env::remove_var("NJD_PASSPHRASE_FILE") };
        fs::remove_dir_all(&d).unwrap();
    }
}
