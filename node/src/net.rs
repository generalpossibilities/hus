//! Authenticated, encrypted links between the three operators of a job.
//!
//! Each pair of operators opens one TCP connection (the lower index
//! connects, the higher accepts) and runs a SIGMA-style handshake with a
//! **hybrid post-quantum key exchange** (X25519 and ML-KEM-768, FIPS 203):
//!
//! ```text
//! I → R:  index_I ‖ ephemeral X25519 key e_I ‖ ephemeral ML-KEM-768 encapsulation key k_I
//! R → I:  index_R ‖ e_R ‖ ML-KEM ciphertext c to k_I ‖ Ed25519 signature of R over T
//! I → R:  Ed25519 signature of I over T
//! T = SHA-256("NJD-NODE-LINK-v2" ‖ job ‖ index_I ‖ index_R ‖ e_I ‖ e_R ‖ SHA-256(k_I) ‖ SHA-256(c))
//! ```
//!
//! Signatures are checked against the signing keys in the committee list
//! (the node registry's). Traffic keys are HKDF-SHA-256 of the X25519
//! secret followed by the ML-KEM secret, salted with `T`, one per direction:
//! they stay secret if either exchange holds, as in TLS's X25519MLKEM768.
//! A recording of a link's traffic (which, for a hand-over, carries
//! shares) is not opened by a future quantum computer breaking X25519.
//! Both key pairs are fresh per link, so links have forward secrecy. The
//! signatures only authenticate the handshake as it happens; they are not
//! post-quantum, and a forger would need a quantum computer during the
//! handshake itself. Frames are `u32 length ‖ ChaCha20-Poly1305(counter
//! nonce)`. Sends are queued to a writer thread, so no operator blocks while
//! all three send at once.
//!
//! **Channels.** Every frame starts with a 2-byte channel number, and a
//! reader thread per link sorts decrypted frames into per-channel inboxes,
//! so concurrent groups of one job ([`Channels::open`], for
//! `hus_sdk::mpc::rss::Engine::fork`) share the link without their
//! messages mixing. A link that closes or fails authentication wakes every
//! waiting receiver with an error.
//!
//! **Bounds.** Only the committee's lower-indexed members' hosts may open a
//! handshake, a few at a time per host and in all; initiators retry until
//! the job's deadline, so a flood delays a real peer but can't lock it out.
//! An authenticated frame is at most [`MAX_FRAME`], a peer's unread queue at
//! most [`MAX_QUEUED`] bytes (more closes the link), a receive waits at most
//! the job's receive timeout, and a write that stalls fails. A closed link
//! or a timeout aborts the job (a panic `njd-node` reports as `aborted`).

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hus_sdk::mpc::rss::Net;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey, MlKem768};
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};

/// ML-KEM-768 encapsulation key and ciphertext sizes.
const KEM_EK: usize = 1184;
const KEM_CT: usize = 1088;
/// The handshake's frames: hello, reply, signature.
const HELLO: usize = 1 + 32 + KEM_EK;
const REPLY: usize = 1 + 32 + KEM_CT + 64;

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

/// The largest frame an authenticated peer may send.
pub const MAX_FRAME: usize = 256 << 20;
/// The most a peer may have queued, unread, before its link is closed.
pub const MAX_QUEUED: usize = 1 << 30;
/// Handshakes in progress at once, per host and in all.
const MAX_HANDSHAKES_PER_HOST: usize = 8;
const MAX_HANDSHAKES: usize = 32;
/// How long a write to a peer may stall.
const WRITE_TIMEOUT: Duration = Duration::from_secs(120);

/// How long a receive waits for a peer (`NJD_RECV_TIMEOUT` seconds; 600).
fn recv_timeout() -> Duration {
    Duration::from_secs(
        std::env::var("NJD_RECV_TIMEOUT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(600),
    )
}

fn read_frame(s: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    read_frame_max(s, MAX_FRAME)
}

/// A frame of at most `max` bytes: before a peer has authenticated, its
/// stated length isn't trusted with an allocation.
fn read_frame_max(s: &mut TcpStream, max: usize) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let n = u32::from_le_bytes(len) as usize;
    if n > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too long",
        ));
    }
    let mut b = vec![0u8; n];
    s.read_exact(&mut b)?;
    Ok(b)
}

/// How long a handshake step may take before the connection is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// What a link's writer thread is asked to do.
enum Out {
    Data(Vec<u8>),
    /// Everything queued before this is written; then acknowledge.
    Flush(Sender<()>),
}

struct Link {
    tx: Sender<Out>,
}

#[derive(Default)]
struct InboxState {
    queues: HashMap<(usize, u16), VecDeque<Vec<u8>>>,
    /// Unread bytes per peer.
    queued: HashMap<usize, usize>,
    closed: std::collections::HashSet<usize>,
}

#[derive(Default)]
struct Inbox {
    state: Mutex<InboxState>,
    ready: Condvar,
}

pub struct TcpNet {
    ch: u16,
    writers: Vec<Option<Sender<Out>>>,
    inbox: Arc<Inbox>,
    /// The job's main channel flushes the links when it goes away.
    main: bool,
    pub sent: Arc<AtomicU64>,
    pub recvd: u64,
    pub recv_timeout: Duration,
}

/// Opens further channels on the same links.
pub struct Channels {
    writers: Vec<Option<Sender<Out>>>,
    inbox: Arc<Inbox>,
    sent: Arc<AtomicU64>,
}

impl Channels {
    /// Channel `ch` (0 is the job's main channel).
    pub fn open(&self, ch: u16) -> TcpNet {
        TcpNet {
            ch,
            writers: self.writers.clone(),
            inbox: self.inbox.clone(),
            main: false,
            sent: self.sent.clone(),
            recvd: 0,
            recv_timeout: recv_timeout(),
        }
    }
}

impl TcpNet {
    pub fn channels(&self) -> Channels {
        Channels {
            writers: self.writers.clone(),
            inbox: self.inbox.clone(),
            sent: self.sent.clone(),
        }
    }
}

impl Net for TcpNet {
    fn send(&mut self, to: usize, data: Vec<u8>) {
        self.sent
            .fetch_add(data.len() as u64 + 22, Ordering::Relaxed);
        let mut framed = Vec::with_capacity(2 + data.len());
        framed.extend_from_slice(&self.ch.to_le_bytes());
        framed.extend_from_slice(&data);
        let tx = self.writers[to].as_ref().expect("no link to that operator");
        if tx.send(Out::Data(framed)).is_err() {
            panic!("link to operator {to} closed");
        }
    }

    fn recv(&mut self, from: usize) -> Vec<u8> {
        let deadline = Instant::now() + self.recv_timeout;
        let mut st = self.inbox.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if let Some(m) = st
                .queues
                .get_mut(&(from, self.ch))
                .and_then(|q| q.pop_front())
            {
                if let Some(q) = st.queued.get_mut(&from) {
                    *q = q.saturating_sub(m.len());
                }
                self.recvd += m.len() as u64 + 22;
                return m;
            }
            if st.closed.contains(&from) {
                panic!("link to operator {from} closed or tampered with");
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                panic!(
                    "operator {from} sent nothing for {} s",
                    self.recv_timeout.as_secs()
                );
            }
            st = self
                .inbox
                .ready
                .wait_timeout(st, left)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }
}

impl Drop for TcpNet {
    /// Every message queued so far reaches its operator before the job's
    /// main channel goes away: each writer flushes and acknowledges. (Other
    /// channels may still hold the queues; the writers outlive them all.)
    fn drop(&mut self) {
        if !self.main {
            return;
        }
        for tx in self.writers.iter().flatten() {
            let (ack, done) = channel();
            if tx.send(Out::Flush(ack)).is_ok() {
                done.recv().ok();
            }
        }
    }
}

/// The responder's side of one handshake, within `HANDSHAKE_TIMEOUT`; `None`
/// for anything that isn't a lower-indexed member proving its key.
fn accept_one(
    mut s: TcpStream,
    job: &str,
    me: usize,
    members: &[Member],
    signing: &SigningKey,
) -> Option<(usize, TcpStream, ChaCha20Poly1305, ChaCha20Poly1305)> {
    s.set_nonblocking(false).ok()?;
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT)).ok()?;
    let hello = read_frame_max(&mut s, HELLO).ok()?;
    if hello.len() != HELLO {
        return None;
    }
    let i = hello[0] as usize;
    let peer = members.iter().find(|m| m.index == i && i < me)?;
    let ei: [u8; 32] = hello[1..33].try_into().unwrap();
    let ek = EncapsulationKey::<MlKem768>::new_from_slice(&hello[33..]).ok()?;
    let (ct, kem_secret) = ek.encapsulate();
    let e = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let er = PublicKey::from(&e).to_bytes();
    let t = transcript(job, i, me, &ei, &er, &hello[33..], &ct);
    let mut reply = vec![me as u8];
    reply.extend_from_slice(&er);
    reply.extend_from_slice(&ct);
    reply.extend_from_slice(&signing.sign(&t).to_bytes());
    write_all(&mut s, &reply).ok()?;
    let sig = read_frame_max(&mut s, 64).ok()?;
    if sig.len() != 64
        || peer
            .key
            .verify_strict(&t, &Signature::from_bytes(sig[..].try_into().unwrap()))
            .is_err()
    {
        return None; // not who it claimed to be
    }
    s.set_read_timeout(None).ok()?;
    let dh = e.diffie_hellman(&PublicKey::from(ei)).to_bytes();
    let (seal, open) = keys(&dh, kem_secret.as_slice(), &t, false);
    Some((i, s, seal, open))
}

fn transcript(
    job: &str,
    i: usize,
    r: usize,
    ei: &[u8; 32],
    er: &[u8; 32],
    kem_ek: &[u8],
    kem_ct: &[u8],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"NJD-NODE-LINK-v2");
    h.update((job.len() as u32).to_le_bytes());
    h.update(job.as_bytes());
    h.update([i as u8, r as u8]);
    h.update(ei);
    h.update(er);
    h.update(Sha256::digest(kem_ek));
    h.update(Sha256::digest(kem_ct));
    h.finalize().into()
}

/// Traffic keys from both exchanges' secrets: X25519 ‖ ML-KEM.
fn keys(
    dh: &[u8; 32],
    kem: &[u8],
    t: &[u8; 32],
    initiator: bool,
) -> (ChaCha20Poly1305, ChaCha20Poly1305) {
    let mut ikm = zeroize::Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh);
    ikm[32..].copy_from_slice(kem);
    let hk = Hkdf::<Sha256>::new(Some(t), &ikm[..]);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    hk.expand(b"initiator to responder", &mut a).unwrap();
    hk.expand(b"responder to initiator", &mut b).unwrap();
    let (seal, open) = if initiator { (a, b) } else { (b, a) };
    (
        ChaCha20Poly1305::new(Key::from_slice(&seal)),
        ChaCha20Poly1305::new(Key::from_slice(&open)),
    )
}

fn link(
    stream: TcpStream,
    peer: usize,
    seal: ChaCha20Poly1305,
    open: ChaCha20Poly1305,
    inbox: Arc<Inbox>,
) -> Link {
    stream.set_nodelay(true).ok();
    stream.set_write_timeout(Some(WRITE_TIMEOUT)).ok();
    let mut writer = stream.try_clone().expect("clone stream");
    let (tx, rx) = channel::<Out>();
    thread::spawn(move || {
        let mut sent = 0u64;
        for out in rx {
            match out {
                Out::Data(msg) => {
                    let frame = seal.encrypt(&nonce(sent), msg.as_ref()).expect("encrypt");
                    sent += 1;
                    if write_all(&mut writer, &frame).is_err() {
                        return;
                    }
                }
                Out::Flush(ack) => {
                    writer.flush().ok();
                    ack.send(()).ok();
                }
            }
        }
        writer.flush().ok();
    });
    let mut reader = stream;
    thread::spawn(move || {
        let mut received = 0u64;
        loop {
            let plain = read_frame(&mut reader)
                .ok()
                .and_then(|f| open.decrypt(&nonce(received), f.as_ref()).ok());
            let mut st = inbox.state.lock().unwrap_or_else(|p| p.into_inner());
            match plain {
                Some(p)
                    if p.len() >= 2
                        && st.queued.get(&peer).copied().unwrap_or(0) + p.len() <= MAX_QUEUED =>
                {
                    received += 1;
                    let ch = u16::from_le_bytes([p[0], p[1]]);
                    *st.queued.entry(peer).or_default() += p.len() - 2;
                    st.queues
                        .entry((peer, ch))
                        .or_default()
                        .push_back(p[2..].to_vec());
                    inbox.ready.notify_all();
                }
                _ => {
                    st.closed.insert(peer);
                    inbox.ready.notify_all();
                    return;
                }
            }
        }
    });
    Link { tx }
}

/// The initiator's side of one handshake with `peer`.
fn initiate(
    job: &str,
    me: usize,
    peer: &Member,
    signing: &SigningKey,
) -> std::io::Result<(TcpStream, ChaCha20Poly1305, ChaCha20Poly1305)> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, m.to_string());
    let mut s = TcpStream::connect(&peer.addr)?;
    s.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let e = EphemeralSecret::random_from_rng(rand::rngs::OsRng);
    let ei = PublicKey::from(&e).to_bytes();
    let (dk, ek) = MlKem768::generate_keypair();
    let ek_bytes = ek.to_bytes();
    let mut hello = vec![me as u8];
    hello.extend_from_slice(&ei);
    hello.extend_from_slice(&ek_bytes);
    write_all(&mut s, &hello)?;
    let reply = read_frame_max(&mut s, REPLY)?;
    if reply.len() != REPLY || reply[0] as usize != peer.index {
        return Err(bad("unexpected handshake reply"));
    }
    let er: [u8; 32] = reply[1..33].try_into().unwrap();
    let ct_bytes = &reply[33..33 + KEM_CT];
    let t = transcript(job, me, peer.index, &ei, &er, &ek_bytes, ct_bytes);
    peer.key
        .verify_strict(
            &t,
            &Signature::from_bytes(reply[33 + KEM_CT..].try_into().unwrap()),
        )
        .map_err(|_| bad("a peer failed to prove its key"))?;
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct_bytes)
        .map_err(|_| bad("bad ML-KEM ciphertext"))?;
    let kem_secret = dk.decapsulate(&ct);
    write_all(&mut s, &signing.sign(&t).to_bytes())?;
    s.set_read_timeout(None)?;
    let dh = e.diffie_hellman(&PublicKey::from(er)).to_bytes();
    let (seal, open) = keys(&dh, kem_secret.as_slice(), &t, true);
    Ok((s, seal, open))
}

/// Connect to the other two members of `job` and authenticate them.
pub fn connect(
    job: &str,
    me: usize,
    members: &[Member],
    signing: &SigningKey,
    timeout: Duration,
) -> std::io::Result<TcpNet> {
    let mine = &members[me];
    let listener = TcpListener::bind(&mine.addr)?;
    let inbox = Arc::new(Inbox::default());
    let mut links: Vec<Option<Link>> = (0..members.len()).map(|_| None).collect();
    let deadline = Instant::now() + timeout;

    // Initiate to every higher index, retrying until the deadline (a peer
    // busy with a flood of strangers' handshakes frees up).
    for peer in members.iter().filter(|m| m.index > me) {
        let (s, seal, open) = loop {
            match initiate(job, me, peer, signing) {
                Ok(x) => break x,
                Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(300)),
                Err(e) => return Err(e),
            }
        };
        links[peer.index] = Some(link(s, peer.index, seal, open, inbox.clone()));
    }

    // Accept every lower index. Each incoming handshake runs in its own
    // thread with a deadline, so a connection that misbehaves or stalls is
    // dropped without delaying anyone else; accepting goes on until the
    // job's deadline.
    let lower = members.iter().filter(|m| m.index < me).count();
    // The hosts the lower-indexed members connect from.
    let hosts: std::collections::HashSet<std::net::IpAddr> = members
        .iter()
        .filter(|m| m.index < me)
        .flat_map(|m| {
            std::net::ToSocketAddrs::to_socket_addrs(&m.addr)
                .into_iter()
                .flatten()
        })
        .map(|a| a.ip())
        .collect();
    let pending: Arc<Mutex<HashMap<std::net::IpAddr, usize>>> = Arc::default();
    listener.set_nonblocking(true)?;
    let (done_tx, done_rx) = channel::<(usize, TcpStream, ChaCha20Poly1305, ChaCha20Poly1305)>();
    let mut accepted = 0;
    while accepted < lower {
        if Instant::now() > deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the lower-indexed operators didn't all connect",
            ));
        }
        match listener.accept() {
            Ok((s, from)) => {
                // Strangers' hosts are dropped at once; members' hosts get a
                // few handshakes at a time.
                let ip = from.ip();
                {
                    let mut p = pending.lock().unwrap_or_else(|p| p.into_inner());
                    let total: usize = p.values().sum();
                    let here = p.entry(ip).or_default();
                    if !hosts.contains(&ip)
                        || *here >= MAX_HANDSHAKES_PER_HOST
                        || total >= MAX_HANDSHAKES
                    {
                        continue;
                    }
                    *here += 1;
                }
                let (job, members, signing, tx, pending) = (
                    job.to_string(),
                    members.to_vec(),
                    signing.clone(),
                    done_tx.clone(),
                    pending.clone(),
                );
                thread::spawn(move || {
                    let r = accept_one(s, &job, me, &members, &signing);
                    if let Some(n) = pending
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .get_mut(&ip)
                    {
                        *n -= 1;
                    }
                    if let Some(r) = r {
                        let _ = tx.send(r);
                    }
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
        while let Ok((i, s, seal, open)) = done_rx.try_recv() {
            if links[i].is_none() {
                links[i] = Some(link(s, i, seal, open, inbox.clone()));
                accepted += 1;
            }
        }
    }
    let writers = links.into_iter().map(|l| l.map(|l| l.tx)).collect();
    Ok(TcpNet {
        ch: 0,
        writers,
        inbox,
        main: true,
        sent: Arc::new(AtomicU64::new(0)),
        recvd: 0,
        recv_timeout: recv_timeout(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bad_or_silent_connection_neither_stalls_nor_exhausts_the_handshake() {
        let keys: Vec<SigningKey> = (21..=23u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let members: Vec<Member> = (0..3)
            .map(|i| Member {
                index: i,
                addr: format!("127.0.0.1:{}", 9470 + i),
                key: keys[i].verifying_key(),
            })
            .collect();
        // Operator 2 accepts; before the real operators arrive, one stranger
        // claims a 4 GB frame and another connects and says nothing.
        let (m2, k2) = (members.clone(), keys[2].clone());
        let acceptor = thread::spawn(move || {
            connect("hardening", 2, &m2, &k2, Duration::from_secs(30)).map(|_| ())
        });
        thread::sleep(Duration::from_millis(300));
        let mut huge = TcpStream::connect(&members[2].addr).unwrap();
        huge.write_all(&u32::MAX.to_le_bytes()).unwrap();
        // And a flood of silent connections, more than the handshake caps:
        // the real operators retry until a slot frees.
        let _silent: Vec<TcpStream> = (0..40)
            .filter_map(|_| TcpStream::connect(&members[2].addr).ok())
            .collect();
        // A classical-only (v1) hello, as from an old node: refused.
        let mut old = TcpStream::connect(&members[2].addr).unwrap();
        let mut v1 = vec![0u8];
        v1.extend_from_slice(&[9; 32]);
        write_all(&mut old, &v1).unwrap();
        let hs: Vec<_> = (0..2)
            .map(|me| {
                let (m, k) = (members.clone(), keys[me].clone());
                thread::spawn(move || {
                    connect("hardening", me, &m, &k, Duration::from_secs(30)).map(|_| ())
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap().unwrap();
        }
        acceptor.join().unwrap().unwrap();
    }

    #[test]
    fn a_silent_peer_aborts_the_receive_at_its_deadline() {
        let keys: Vec<SigningKey> = (31..=33u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let members: Vec<Member> = (0..3)
            .map(|i| Member {
                index: i,
                addr: format!("127.0.0.1:{}", 9480 + i),
                key: keys[i].verifying_key(),
            })
            .collect();
        let hs: Vec<_> = (0..3)
            .map(|me| {
                let (m, k) = (members.clone(), keys[me].clone());
                thread::spawn(move || {
                    let mut net = connect("silent", me, &m, &k, Duration::from_secs(10)).unwrap();
                    net.recv_timeout = Duration::from_millis(500);
                    if me == 0 {
                        // Nobody sends to operator 0: its receive gives up.
                        let t = Instant::now();
                        let r =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| net.recv(1)));
                        assert!(r.is_err() && t.elapsed() < Duration::from_secs(5));
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    }

    #[test]
    fn channels_share_a_link_without_mixing() {
        let keys: Vec<SigningKey> = (11..=13u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let members: Vec<Member> = (0..3)
            .map(|i| Member {
                index: i,
                addr: format!("127.0.0.1:{}", 9450 + i),
                key: keys[i].verifying_key(),
            })
            .collect();
        let hs: Vec<_> = (0..3)
            .map(|me| {
                let (m, k) = (members.clone(), keys[me].clone());
                thread::spawn(move || {
                    let mut main =
                        connect("channels", me, &m, &k, Duration::from_secs(10)).unwrap();
                    let chans = main.channels();
                    // Channels 1 and 2 in their own threads, the main channel here.
                    let workers: Vec<_> = (1..=2u16)
                        .map(|ch| {
                            let mut net = chans.open(ch);
                            thread::spawn(move || {
                                for round in 0..50u32 {
                                    let msg = [
                                        ch.to_le_bytes().as_slice(),
                                        &(me as u32).to_le_bytes(),
                                        &round.to_le_bytes(),
                                    ]
                                    .concat();
                                    net.send((me + 1) % 3, msg.clone());
                                    net.send((me + 2) % 3, msg);
                                    for from in [(me + 1) % 3, (me + 2) % 3] {
                                        let got = net.recv(from);
                                        let want = [
                                            ch.to_le_bytes().as_slice(),
                                            &(from as u32).to_le_bytes(),
                                            &round.to_le_bytes(),
                                        ]
                                        .concat();
                                        assert_eq!(got, want, "channel {ch} round {round}");
                                    }
                                }
                            })
                        })
                        .collect();
                    for round in 0..50u32 {
                        main.send((me + 1) % 3, vec![9; 1000 + round as usize]);
                        assert_eq!(main.recv((me + 2) % 3).len(), 1000 + round as usize);
                    }
                    for w in workers {
                        w.join().unwrap();
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    }

    #[test]
    #[ignore = "measurement"]
    fn link_throughput() {
        let keys: Vec<SigningKey> = (1..=3u8)
            .map(|i| SigningKey::from_bytes(&[i; 32]))
            .collect();
        let members: Vec<Member> = (0..3)
            .map(|i| Member {
                index: i,
                addr: format!("127.0.0.1:{}", 9400 + i),
                key: keys[i].verifying_key(),
            })
            .collect();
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
            std::println!(
                "operator {i}: {:.3} s per 2.2 MB exchange",
                h.join().unwrap()
            );
        }
    }
}
