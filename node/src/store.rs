//! The node's record store: the encrypted enrolment records, kept on the
//! node instead of on chain.
//!
//! A record is `identity ‖ capsule ‖ nonce ‖ LowMC body`, encrypted to the
//! committee's key, so holding one reveals nothing. The chain keeps only
//! what must be agreed: the HUS registry's entry (identity, record
//! commitment) for each enrolment, where the commitment is
//! `SHA-256("HUS-RECORD-v2" ‖ registry ‖ record)`. Every record is filed
//! under its commitment and checked against it whenever it is read or
//! received, so a node can neither swap a record nor make one up.
//!
//! Records are written whole to a temporary file and renamed into place,
//! so a crash never leaves a half record. Because they are encrypted,
//! copies are safe anywhere: back the directory up as often as wanted.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::chain::record_commitment;

type Res<T> = Result<T, String>;

pub struct Store {
    dir: PathBuf,
    registry: [u8; 64],
}

impl Store {
    pub fn open(dir: &Path, registry: [u8; 64]) -> Res<Self> {
        fs::create_dir_all(dir).map_err(|e| format!("record store {}: {e}", dir.display()))?;
        Ok(Store {
            dir: dir.to_path_buf(),
            registry,
        })
    }

    fn path(&self, commitment: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.rec", hex::encode(commitment)))
    }

    pub fn commitment(&self, record: &[u8]) -> [u8; 32] {
        record_commitment(&self.registry, record)
    }

    /// Every record held, with when it was filed.
    pub fn list(&self) -> Vec<([u8; 32], std::time::SystemTime)> {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let c: [u8; 32] = hex::decode(name.strip_suffix(".rec")?)
                    .ok()?
                    .try_into()
                    .ok()?;
                Some((c, e.metadata().ok()?.modified().ok()?))
            })
            .collect()
    }

    /// The evidence vouching for a record (`admission`), beside it.
    pub fn put_evidence(&self, commitment: &[u8; 32], evidence: &serde_json::Value) -> Res<()> {
        let path = self.dir.join(format!("{}.att", hex::encode(commitment)));
        fs::write(path, evidence.to_string()).map_err(|e| e.to_string())
    }

    pub fn evidence(&self, commitment: &[u8; 32]) -> Option<serde_json::Value> {
        serde_json::from_slice(
            &fs::read(self.dir.join(format!("{}.att", hex::encode(commitment)))).ok()?,
        )
        .ok()
    }

    /// Keep the request that removed the enrolment `commitment` (its record
    /// stays: it is still compared).
    pub fn put_removal(&self, commitment: &[u8; 32], request: &serde_json::Value) -> Res<()> {
        fs::write(
            self.dir
                .join(format!("{}.removal", hex::encode(commitment))),
            request.to_string(),
        )
        .map_err(|e| e.to_string())
    }

    /// Mark that an enrolment attempt for `commitment` reached its audit
    /// coin. Returns whether an earlier attempt did and never finished (an
    /// abort, perhaps by an operator dodging an audit): the retry then gets
    /// the full comparison.
    pub fn begin_attempt(&self, commitment: &[u8; 32]) -> Res<bool> {
        let path = self
            .dir
            .join(format!("{}.attempt", hex::encode(commitment)));
        let earlier = path.exists();
        if !earlier {
            fs::write(&path, b"").map_err(|e| e.to_string())?;
        }
        Ok(earlier)
    }

    /// The attempt reached a final outcome.
    pub fn end_attempt(&self, commitment: &[u8; 32]) {
        let _ = fs::remove_file(
            self.dir
                .join(format!("{}.attempt", hex::encode(commitment))),
        );
    }

    /// Bind this node's enrolment signature for slot `index` to one
    /// enrolment (identity ‖ record), for good, before the signature leaves.
    /// The contract slashes a node for two different signed enrolments on
    /// one slot, landed or not, so a second, different one is never signed.
    /// `Ok(Ok(()))`: bound now, or already to this same enrolment (an
    /// identical retry). `Ok(Err(other))`: bound to another enrolment.
    /// Creation is exclusive, so concurrent jobs can't both win.
    pub fn bind_slot(
        &self,
        index: u32,
        identity: &[u8; 32],
        record: &[u8; 32],
    ) -> Res<Result<(), [u8; 64]>> {
        let path = self.dir.join(format!("sign-{index}.bound"));
        let mut payload = [0u8; 64];
        payload[..32].copy_from_slice(identity);
        payload[32..].copy_from_slice(record);
        // Written whole to a unique temporary file, then linked into place:
        // the link is atomic and fails if the slot is already bound, so no
        // job ever sees a half-written binding.
        let tmp = self.dir.join(format!(
            ".sign-{index}.{}.{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        ));
        {
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(&payload)
                .and_then(|_| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        let linked = fs::hard_link(&tmp, &path);
        let _ = fs::remove_file(&tmp);
        match linked {
            Ok(()) => {
                crate::secret::sync_dir(&path)?;
                Ok(Ok(()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let had = fs::read(&path).map_err(|e| e.to_string())?;
                let other = <[u8; 64]>::try_from(had.as_slice())
                    .map_err(|_| format!("{}: not a slot binding", path.display()))?;
                Ok(if other == payload { Ok(()) } else { Err(other) })
            }
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// The fully signed enrolment body for slot `index`, kept so any operator
    /// can get a stalled one on chain instead of signing the slot again.
    pub fn put_slot_body(&self, index: u32, body: &[u8]) -> Res<()> {
        crate::secret::write_0600(&self.dir.join(format!("sign-{index}.body")), body)
    }

    pub fn slot_body(&self, index: u32) -> Option<Vec<u8>> {
        fs::read(self.dir.join(format!("sign-{index}.body"))).ok()
    }

    /// Delete the record filed under `commitment` (a revoked enrolment).
    pub fn remove(&self, commitment: &[u8; 32]) -> bool {
        let _ = fs::remove_file(self.dir.join(format!("{}.att", hex::encode(commitment))));
        fs::remove_file(self.path(commitment)).is_ok()
    }

    /// File a record; returns its commitment.
    pub fn put(&self, record: &[u8]) -> Res<[u8; 32]> {
        let c = self.commitment(record);
        let path = self.path(&c);
        // Skipped only if the copy here is intact: a damaged one is replaced,
        // atomically, by this verified copy (its commitment is its name).
        if self.get(&c).is_none() {
            let tmp = self.dir.join(format!(
                ".{}.{}.{:?}.tmp",
                hex::encode(c),
                std::process::id(),
                std::thread::current().id()
            ));
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(record)
                .and_then(|_| f.sync_all())
                .map_err(|e| e.to_string())?;
            fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
            crate::secret::sync_dir(&path)?;
        }
        Ok(c)
    }

    /// The record filed under `commitment`, if this node has it and it is
    /// intact (a corrupted file counts as missing).
    pub fn get(&self, commitment: &[u8; 32]) -> Option<Vec<u8>> {
        let r = fs::read(self.path(commitment)).ok()?;
        (self.commitment(&r) == *commitment).then_some(r)
    }

    /// Accept a record received for `commitment`; refuse anything else.
    pub fn put_expected(&self, commitment: &[u8; 32], record: &[u8]) -> Res<()> {
        if self.commitment(record) != *commitment {
            return Err(format!(
                "a record sent for {} doesn't match it",
                hex::encode(&commitment[..8])
            ));
        }
        self.put(record).map(|_| ())
    }
}

/// This operator's ring shares of enrolled templates
/// (`hus_sdk::mpc::job::shares_to_bytes`), one file per record commitment:
/// `"NJDS" ‖ version 1 ‖ operator ‖ tag (32) ‖ values (u32) ‖ shares`. The
/// tag names the sharing (the job that made it); operators use a file only
/// when all three tags agree. **These are secret**, like the key's share:
/// mode 0600, and never copied off the node.
///
/// With a node passphrase the files are sealed (`crate::secret`), all with
/// the directory's salt (`.salt`, not secret), so a job derives one key for
/// the whole store.
pub struct Shares {
    dir: PathBuf,
    salt: [u8; 16],
}

impl Shares {
    pub fn open(dir: &Path) -> Res<Self> {
        fs::create_dir_all(dir).map_err(|e| format!("share store {}: {e}", dir.display()))?;
        let sp = dir.join(".salt");
        let salt = match fs::read(&sp)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        {
            Some(s) => s,
            None => {
                let s = crate::secret::process_salt();
                fs::write(&sp, s).map_err(|e| e.to_string())?;
                s
            }
        };
        Ok(Shares {
            dir: dir.to_path_buf(),
            salt,
        })
    }

    /// Seal every unsealed file (`njd-node seal-secrets`); how many.
    pub fn seal_all(&self) -> Res<usize> {
        let mut n = 0;
        for c in self.list() {
            let p = self.path(&c);
            let raw = fs::read(&p).map_err(|e| e.to_string())?;
            if !crate::secret::is_sealed(&raw) {
                crate::secret::write(&p, &zeroize::Zeroizing::new(raw), &self.salt)?;
                n += 1;
            }
        }
        Ok(n)
    }

    fn path(&self, commitment: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.sh", hex::encode(commitment)))
    }

    fn read(
        &self,
        commitment: &[u8; 32],
        me: usize,
        lanes: usize,
    ) -> Option<([u8; 32], zeroize::Zeroizing<Vec<u8>>)> {
        let raw = fs::read(self.path(commitment)).ok()?;
        let b = match crate::secret::open(&raw) {
            Ok(b) => b,
            Err(e) => {
                // Wrong or missing passphrase: say so, and treat as missing
                // (the record is converted again).
                eprintln!("njd-node: {}: {e}", self.path(commitment).display());
                return None;
            }
        };
        if b.len() != 42 + 4 * lanes || &b[..4] != b"NJDS" || b[4] != 1 || b[5] as usize != me {
            return None;
        }
        if u32::from_le_bytes(b[38..42].try_into().unwrap()) as usize != lanes {
            return None;
        }
        Some((
            b[6..38].try_into().unwrap(),
            zeroize::Zeroizing::new(b[42..].to_vec()),
        ))
    }

    /// The commitments this operator holds shares for.
    pub fn list(&self) -> Vec<[u8; 32]> {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        rd.flatten()
            .filter_map(|e| {
                hex::decode(e.file_name().to_str()?.strip_suffix(".sh")?)
                    .ok()?
                    .try_into()
                    .ok()
            })
            .collect()
    }

    /// The tag of the sharing held for `commitment`, or zeros if none (or
    /// unreadable).
    pub fn tag(&self, commitment: &[u8; 32], me: usize, lanes: usize) -> [u8; 32] {
        self.read(commitment, me, lanes)
            .map(|(t, _)| t)
            .unwrap_or([0; 32])
    }

    pub fn load(
        &self,
        commitment: &[u8; 32],
        me: usize,
        lanes: usize,
    ) -> Option<hus_sdk::mpc::arith::Arith> {
        let (_, b) = self.read(commitment, me, lanes)?;
        hus_sdk::mpc::job::shares_from_bytes(me, &b, lanes)
    }

    pub fn save(
        &self,
        commitment: &[u8; 32],
        me: usize,
        tag: &[u8; 32],
        a: &hus_sdk::mpc::arith::Arith,
    ) -> Res<()> {
        let mut b = zeroize::Zeroizing::new(b"NJDS".to_vec());
        b.push(1);
        b.push(me as u8);
        b.extend_from_slice(tag);
        b.extend_from_slice(&(a.lanes as u32).to_le_bytes());
        b.extend(zeroize::Zeroizing::new(hus_sdk::mpc::job::shares_to_bytes(me, a)).iter());
        crate::secret::write(&self.path(commitment), &b, &self.salt)
    }
}

/// An epoch's shuffled store (`njd-node reshuffle`): this operator's ring
/// shares of every member, at positions no operator can map back to the
/// registry (`hus_sdk::mpc::shuffle`). `epoch.json` names the epoch (`tag`)
/// and its members **sorted by commitment**, so the file says who is in
/// the epoch but not where; `pos-…` are the positions' shares, secret like
/// every share file. Only irises are shuffled; fingers stay in the kept
/// shares for the full path.
pub struct Epoch {
    dir: PathBuf,
    pub tag: [u8; 32],
    pub members: Vec<[u8; 32]>,
}

fn position_key(k: usize) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[..8].copy_from_slice(&(k as u64).to_le_bytes());
    c[8..16].copy_from_slice(b"position");
    c
}

/// A position's iris values (the epoch holds nothing else: about 32 KB per
/// position per operator).
fn iris_key(k: usize) -> [u8; 32] {
    let mut c = position_key(k);
    c[16..20].copy_from_slice(b"iris");
    c
}

/// An epoch's positions (irises only) read on demand, for
/// `hus_sdk::mpc::job::screen_epoch`. A missing or foreign file stops the
/// node (the operators checked they hold the same epoch before the job).
pub struct EpochSource {
    shares: Shares,
    tag: [u8; 32],
    count: usize,
    me: usize,
    iris_lanes: usize,
}

impl hus_sdk::mpc::job::PositionSource for EpochSource {
    fn len(&self) -> usize {
        self.count
    }
    fn position(&self, k: usize, _: &hus_sdk::mpc::job::Layout) -> hus_sdk::mpc::arith::Arith {
        let key = iris_key(k);
        assert_eq!(
            self.shares.tag(&key, self.me, self.iris_lanes),
            self.tag,
            "epoch position {k} is missing or from another epoch"
        );
        self.shares
            .load(&key, self.me, self.iris_lanes)
            .unwrap_or_else(|| panic!("epoch position {k} is unreadable"))
    }
}

impl Epoch {
    /// The epoch in `dir`, if there is a readable one.
    pub fn open(dir: &Path) -> Option<Epoch> {
        let v: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("epoch.json")).ok()?).ok()?;
        let hex32 = |s: &serde_json::Value| -> Option<[u8; 32]> {
            hex::decode(s.as_str()?).ok()?.try_into().ok()
        };
        let tag = hex32(&v["tag"])?;
        let members = v["members"]
            .as_array()?
            .iter()
            .map(hex32)
            .collect::<Option<Vec<_>>>()?;
        Some(Epoch {
            dir: dir.to_path_buf(),
            tag,
            members,
        })
    }

    /// The positions, read on demand; checks the first and last are there.
    pub fn source(&self, me: usize, iris_lanes: usize) -> Res<EpochSource> {
        let shares = Shares::open(&self.dir)?;
        let n = self.members.len();
        for k in [0, n.saturating_sub(1)] {
            if n > 0 && shares.tag(&iris_key(k), me, iris_lanes) != self.tag {
                return Err(format!(
                    "epoch position {k} is missing or from another epoch"
                ));
            }
        }
        Ok(EpochSource {
            shares,
            tag: self.tag,
            count: n,
            me,
            iris_lanes,
        })
    }

    /// Write a new epoch into `dir`, replacing the old one only once the
    /// new one is complete.
    pub fn write(
        dir: &Path,
        me: usize,
        tag: &[u8; 32],
        members: &[[u8; 32]],
        positions: &[hus_sdk::mpc::arith::Arith],
    ) -> Res<()> {
        let new = dir.with_extension("new");
        let old = dir.with_extension("old");
        let _ = fs::remove_dir_all(&new);
        let sh = Shares::open(&new)?;
        for (k, a) in positions.iter().enumerate() {
            sh.save(&iris_key(k), me, tag, a)?;
        }
        let mut sorted = members.to_vec();
        sorted.sort();
        let v = serde_json::json!({"tag": hex::encode(tag), "count": sorted.len(),
            "members": sorted.iter().map(hex::encode).collect::<Vec<_>>()});
        fs::write(new.join("epoch.json"), v.to_string()).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir_all(&old);
        if dir.exists() {
            fs::rename(dir, &old).map_err(|e| e.to_string())?;
        }
        fs::rename(&new, dir).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir_all(&old);
        Ok(())
    }
}

/// Who sends which record, given what each operator lacks: for every
/// record someone lacks, the lowest-indexed operator that has it.
/// `lacks[i][k]` is whether operator `i` lacks record `k`. Returns, per
/// operator, the record indices it sends; `Err` names a record no operator
/// has.
#[allow(clippy::needless_range_loop)]
pub fn plan(lacks: &[Vec<bool>; 3]) -> Result<[Vec<usize>; 3], usize> {
    let n = lacks[0].len();
    let mut sends: [Vec<usize>; 3] = Default::default();
    for k in 0..n {
        if (0..3).all(|i| !lacks[i][k]) {
            continue;
        }
        match (0..3).find(|&i| !lacks[i][k]) {
            Some(i) => sends[i].push(k),
            None => return Err(k),
        }
    }
    Ok(sends)
}

pub fn bitmap(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (k, &b) in bits.iter().enumerate() {
        if b {
            out[k / 8] |= 1 << (k % 8);
        }
    }
    out
}

pub fn from_bitmap(b: &[u8], n: usize) -> Res<Vec<bool>> {
    if b.len() != n.div_ceil(8) {
        return Err("bad bitmap".into());
    }
    Ok((0..n).map(|k| b[k / 8] >> (k % 8) & 1 == 1).collect())
}

/// Records as one message: `(u32 index ‖ u32 length ‖ bytes)*`.
pub fn pack_records(items: &[(usize, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (k, r) in items {
        out.extend_from_slice(&(*k as u32).to_le_bytes());
        out.extend_from_slice(&(r.len() as u32).to_le_bytes());
        out.extend_from_slice(r);
    }
    out
}

pub fn unpack_records(mut b: &[u8]) -> Res<Vec<(usize, Vec<u8>)>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < 8 {
            return Err("truncated records message".into());
        }
        let k = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
        let len = u32::from_le_bytes(b[4..8].try_into().unwrap()) as usize;
        if b.len() < 8 + len {
            return Err("truncated records message".into());
        }
        out.push((k, b[8..8 + len].to_vec()));
        b = &b[8 + len..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("njd-store-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn records_are_filed_and_checked_by_commitment() {
        let d = tmp("filed");
        let s = Store::open(&d, [3; 64]).unwrap();
        let r = vec![9u8; 500];
        let c = s.put(&r).unwrap();
        assert_eq!(c, record_commitment(&[3; 64], &r));
        assert_eq!(s.get(&c).unwrap(), r);
        // A record for another registry has another commitment.
        assert_ne!(Store::open(&d, [4; 64]).unwrap().commitment(&r), c);
        // A swapped record is refused, and a corrupted file reads as missing.
        assert!(s.put_expected(&c, &[8u8; 500]).is_err());
        fs::write(d.join(format!("{}.rec", hex::encode(c))), [8u8; 500]).unwrap();
        assert!(s.get(&c).is_none());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn share_files_round_trip_and_reject_another_operator() {
        let d = tmp("shares");
        let sh = Shares::open(&d).unwrap();
        let mut a = hus_sdk::mpc::arith::Arith::zero(5);
        a.parts = [vec![1, 2, 3, 4, 0x1_0005], vec![6, 7, 8, 9, 10], vec![0; 5]];
        sh.save(&[1; 32], 0, &[9; 32], &a).unwrap();
        assert_eq!(sh.tag(&[1; 32], 0, 5), [9; 32]);
        let back = sh.load(&[1; 32], 0, 5).unwrap();
        assert_eq!(back.parts[0], vec![1, 2, 3, 4, 5], "kept to 16 bits");
        assert_eq!(back.parts[1], a.parts[1]);
        assert_eq!(
            sh.tag(&[1; 32], 1, 5),
            [0; 32],
            "another operator's file is not ours"
        );
        assert_eq!(sh.tag(&[1; 32], 0, 6), [0; 32], "another layout");
        assert_eq!(sh.tag(&[2; 32], 0, 5), [0; 32]);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unfinished_attempt_is_remembered() {
        let d = tmp("attempts");
        let s = Store::open(&d, [3; 64]).unwrap();
        assert!(!s.begin_attempt(&[1; 32]).unwrap(), "a first attempt");
        assert!(
            s.begin_attempt(&[1; 32]).unwrap(),
            "a retry after an attempt that never finished"
        );
        s.end_attempt(&[1; 32]);
        assert!(
            !s.begin_attempt(&[1; 32]).unwrap(),
            "finished: a fresh start"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_lowest_holder_sends_and_a_lost_record_is_named() {
        let lacks = [
            vec![false, true, false, true],
            vec![true, false, false, true],
            vec![true, true, false, false],
        ];
        let sends = plan(&lacks).unwrap();
        assert_eq!(sends, [vec![0], vec![1], vec![3]]);
        let lost = [vec![false, true], vec![false, true], vec![false, true]];
        assert_eq!(plan(&lost), Err(1));
        assert_eq!(from_bitmap(&bitmap(&lacks[2]), 4).unwrap(), lacks[2]);
        let items = vec![(0, vec![1, 2, 3]), (5, vec![])];
        assert_eq!(unpack_records(&pack_records(&items)).unwrap(), items);
    }

    #[test]
    fn a_slot_is_signed_for_one_enrolment_only() {
        let dir = std::env::temp_dir().join(format!("njd-bind-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let st = Store::open(&dir, [3; 64]).unwrap();
        assert_eq!(st.bind_slot(7, &[1; 32], &[2; 32]).unwrap(), Ok(()));
        assert_eq!(
            st.bind_slot(7, &[1; 32], &[2; 32]).unwrap(),
            Ok(()),
            "an identical retry"
        );
        let mut other = [0u8; 64];
        other[..32].fill(1);
        other[32..].fill(2);
        assert_eq!(
            st.bind_slot(7, &[1; 32], &[9; 32]).unwrap(),
            Err(other),
            "another record"
        );
        assert_eq!(
            st.bind_slot(8, &[1; 32], &[9; 32]).unwrap(),
            Ok(()),
            "another slot"
        );
        // Racing jobs: exactly one record wins slot 9.
        let wins: usize = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..8u8)
                .map(|k| {
                    sc.spawn({
                        let st = &st;
                        move || st.bind_slot(9, &[k; 32], &[k; 32]).unwrap().is_ok()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap() as usize).sum()
        });
        assert_eq!(wins, 1);
        assert!(
            fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")),
            "no temporary files left"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_record_is_repaired_by_a_verified_copy() {
        let dir = tmp("repair");
        let st = Store::open(&dir, [3; 64]).unwrap();
        let rec = vec![7u8; 300];
        let c = st.put(&rec).unwrap();
        let mut bad = rec.clone();
        bad[10] ^= 1;
        fs::write(st.path(&c), &bad).unwrap();
        assert!(st.get(&c).is_none(), "damaged counts as missing");
        // Two healthy peers' copies arriving at once both leave it intact.
        std::thread::scope(|sc| {
            for _ in 0..4 {
                sc.spawn(|| st.put_expected(&c, &rec).unwrap());
            }
        });
        assert_eq!(st.get(&c), Some(rec.clone()));
        assert!(
            st.put_expected(&c, &bad).is_err(),
            "a wrong copy is refused"
        );
        assert_eq!(st.get(&c), Some(rec));
        let _ = fs::remove_dir_all(&dir);
    }
}
