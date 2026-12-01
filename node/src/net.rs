//! Authenticated, encrypted links between the three operators of a job.
//!
//! Each pair of operators opens one TCP connection (the lower index
//! connects, the higher accepts) and runs a SIGMA-style handshake:
//!
//! ```text
//! I → R:  index_I ‖ ephemeral X25519 key e_I
//! R → I:  index_R ‖ e_R ‖ Ed25519 signature of R over T
//! I → R:  Ed25519 signature of I over T
//! T = SHA-256("NJD-NODE-LINK-v1" ‖ job ‖ index_I ‖ index_R ‖ e_I ‖ e_R)
//! ```
//!
//! Signatures are checked against the signing keys in the committee list
//! (the node registry's). Traffic keys are HKDF-SHA-256 of the ephemeral
//! Diffie–Hellman secret, salted with `T`, one per direction, so links have
//! forward secrecy. Frames are `u32 length ‖ ChaCha20-Poly1305(counter
//! nonce)`. Sends are queued to a writer thread, so no operator blocks while
//! all three send at once.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hus_sdk::mpc::rss::Net;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

#[derive(Debug, Clone)]
pub struct Member {
    pub index: usize,
    pub addr: String,
    pub key: VerifyingKey,
}

fn nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    *Nonce::from_slice(&n)
}

fn write_all(s: &mut TcpStream, b: &[u8]) -> std::io::Result<()> {
    s.write_all(&(b.len() as u32).to_le_bytes())?;
    s.write_all(b)
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let mut b = vec![0u8; u32::from_le_bytes(len) as usize];
    s.read_exact(&mut b)?;
    Ok(b)
}

struct Link {
    tx: Option<Sender<Vec<u8>>>,
    writer: Option<thread::JoinHandle<()>>,
    reader: TcpStream,
    open: ChaCha20Poly1305,
    received: u64,
}

pub struct TcpNet {
    links: Vec<Option<Link>>,
    pub sent: Arc<AtomicU64>,
    pub recvd: u64,
}

impl Net for TcpNet {
    fn send(&mut self, to: usize, data: Vec<u8>) {
        self.sent.fetch_add(data.len() as u64 + 20, Ordering::Relaxed);
        let l = self.links[to].as_ref().expect("no link to that operator");
        l.tx.as_ref().expect("link closed").send(data).expect("link writer gone");
    }

    fn recv(&mut self, from: usize) -> Vec<u8> {
        let l = self.links[from].as_mut().expect("no link to that operator");
        let frame = read_frame(&mut l.reader).expect("link closed");
        self.recvd += frame.len() as u64 + 4;
        let plain = l.open.decrypt(&nonce(l.received), frame.as_ref()).expect("a frame failed authentication: link tampered with");
        l.received += 1;
        plain
    }
}

impl Drop for TcpNet {
    /// Every queued message reaches its operator before this one goes away:
    /// close each writer's queue and wait for it to drain.
    fn drop(&mut self) {
        for l in self.links.iter_mut().flatten() {
            l.tx.take();
            if let Some(h) = l.writer.take() {
                h.join().ok();
            }
        }
    }
}

fn transcript(job: &str, i: usize, r: usize, ei: &[u8; 32], er: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NJD-NODE-LINK-v1");
    h.update((job.len() as u32).to_le_bytes());
    h.update(job.as_bytes());
    h.update([i as u8, r as u8]);
    h.update(ei);
    h.update(er);
    h.finalize().into()
}

fn keys(secret: [u8; 32], t: &[u8; 32], initiator: bool) -> (ChaCha20Poly1305, ChaCha20Poly1305) {
    let hk = Hkdf::<Sha256>::new(Some(t), &secret);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    hk.expand(b"initiator to responder", &mut a).unwrap();
    hk.expand(b"responder to initiator", &mut b).unwrap();
    let (seal, open) = if initiator { (a, b) } else { (b, a) };
    (ChaCha20Poly1305::new(Key::from_slice(&seal)), ChaCha20Poly1305::new(Key::from_slice(&open)))
}

fn link(stream: TcpStream, seal: ChaCha20Poly1305, open: ChaCha20Poly1305) -> Link {
    stream.set_nodelay(true).ok();
    let mut writer = stream.try_clone().expect("clone stream");
    let (tx, rx) = channel::<Vec<u8>>();
    let handle = thread::spawn(move || {
        let mut sent = 0u64;
        for msg in rx {
            let frame = seal.encrypt(&nonce(sent), msg.as_ref()).expect("encrypt");
            sent += 1;
            if write_all(&mut writer, &frame).is_err() {
                return;
            }
        }
        writer.flush().ok();
    });
    Link { tx: Some(tx), writer: Some(handle), reader: stream, open, received: 0 }
}

/// Connect to the other two members of `job` and authenticate them.
pub fn connect(job: &str, me: usize, members: &[Member], signing: &SigningKey, timeout: Duration) -> std::io::Result<TcpNet> {
    let mine = &members[me];
    let listener = TcpListener::bind(&mine.addr)?;
    let mut links: Vec<Option<Link>> = (0..members.len()).map(|_| None).collect();
    let deadline = Instant::now() + timeout;
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, m.to_string());

    // Initiate to every higher index.
    for peer in members.iter().filter(|m| m.index > me) {
        let mut s = loop {
            match TcpStream::connect(&peer.addr) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(300)),
                Err(e) => return Err(e),
            }
        };
        let e = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let ei = PublicKey::from(&e).to_bytes();
        let mut hello = vec![me as u8];
        hello.extend_from_slice(&ei);
        write_all(&mut s, &hello)?;
        let reply = read_frame(&mut s)?;
        if reply.len() != 1 + 32 + 64 || reply[0] as usize != peer.index {
            return Err(bad("unexpected handshake reply"));
        }
        let er: [u8; 32] = reply[1..33].try_into().unwrap();
        let t = transcript(job, me, peer.index, &ei, &er);
        peer.key
            .verify_strict(&t, &Signature::from_bytes(reply[33..97].try_into().unwrap()))
            .map_err(|_| bad("a peer failed to prove its key"))?;
        write_all(&mut s, &signing.sign(&t).to_bytes())?;
        let shared = e.diffie_hellman(&PublicKey::from(er)).to_bytes();
        let (seal, open) = keys(shared, &t, true);
        links[peer.index] = Some(link(s, seal, open));
    }

    // Accept every lower index.
    let lower = members.iter().filter(|m| m.index < me).count();
    let mut accepted = 0;
    while accepted < lower {
        let (mut s, _) = listener.accept()?;
        let hello = read_frame(&mut s)?;
        if hello.len() != 33 {
            continue;
        }
        let i = hello[0] as usize;
        let Some(peer) = members.iter().find(|m| m.index == i && i < me) else { continue };
        if links[i].is_some() {
            continue;
        }
        let ei: [u8; 32] = hello[1..33].try_into().unwrap();
        let e = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
        let er = PublicKey::from(&e).to_bytes();
        let t = transcript(job, i, me, &ei, &er);
        let mut reply = vec![me as u8];
        reply.extend_from_slice(&er);
        reply.extend_from_slice(&signing.sign(&t).to_bytes());
        write_all(&mut s, &reply)?;
        let sig = read_frame(&mut s)?;
        if sig.len() != 64 || peer.key.verify_strict(&t, &Signature::from_bytes(sig[..].try_into().unwrap())).is_err() {
            continue; // not who it claimed to be
        }
        let shared = e.diffie_hellman(&PublicKey::from(ei)).to_bytes();
        let (seal, open) = keys(shared, &t, false);
        links[i] = Some(link(s, seal, open));
        accepted += 1;
    }
    Ok(TcpNet { links, sent: Arc::new(AtomicU64::new(0)), recvd: 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "measurement"]
    fn link_throughput() {
        let keys: Vec<SigningKey> = (1..=3u8).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
        let members: Vec<Member> =
            (0..3).map(|i| Member { index: i, addr: format!("127.0.0.1:{}", 9400 + i), key: keys[i].verifying_key() }).collect();
        let hs: Vec<_> = (0..3)
            .map(|me| {
                let (m, k) = (members.clone(), keys[me].clone());
                thread::spawn(move || {
                    let mut net = connect("bench", me, &m, &k, Duration::from_secs(10)).unwrap();
                    let msg = vec![7u8; 2_200_000];
                    let t = Instant::now();
                    for _ in 0..5 {
                        net.send((me + 2) % 3, msg.clone());
                        let got = net.recv((me + 1) % 3);
                        assert_eq!(got.len(), msg.len());
                    }
                    t.elapsed().as_secs_f64() / 5.0
                })
            })
            .collect();
        for (i, h) in hs.into_iter().enumerate() {
            std::println!("operator {i}: {:.3} s per 2.2 MB exchange", h.join().unwrap());
        }
    }
}
