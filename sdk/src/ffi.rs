#![allow(clippy::not_unsafe_ptr_arg_deref)]

extern crate alloc;

use alloc::alloc::{alloc, dealloc, Layout};
use core::ffi::{c_char, c_void};
use core::mem::{align_of, size_of};
use core::ptr;

use crate::projection::derive_and_project;
use crate::prover::{prove_projected, verify_projected};
use crate::MAX_PROJ_DIM;

// ---------------------------------------------------------------------------
// Thread-local error buffer
// ---------------------------------------------------------------------------
std::thread_local! {
    static LAST_ERROR: std::cell::RefCell<Option<std::ffi::CString>> =
        const { std::cell::RefCell::new(None) };
}

fn set_error(msg: &str) {
    LAST_ERROR.with(|e| *e.borrow_mut() = Some(std::ffi::CString::new(msg).unwrap_or_default()));
}

// ---------------------------------------------------------------------------
// Memory management: store a header before each allocation so any buffer
// can be freed via `hus_free_buffer` without knowing its type or length.
// ---------------------------------------------------------------------------

#[repr(C)]
struct AllocHeader {
    byte_count: usize,
}

/// Allocate a buffer, storing the total byte count in a header before the
/// returned pointer. The caller receives a pointer to `T` and must free
/// with `hus_free_buffer`.
///
/// # Safety
///
/// Assumes `data` was allocated by Rust's global allocator.
#[allow(unsafe_code)]
unsafe fn alloc_buf<T: Copy>(data: &[T]) -> *mut T {
    let elem_size = size_of::<T>();
    let byte_count = data.len().checked_mul(elem_size).expect("overflow");
    let header = size_of::<AllocHeader>();

    let layout = Layout::from_size_align(
        header + byte_count,
        align_of::<AllocHeader>().max(align_of::<T>()),
    )
    .expect("invalid layout");

    let base: *mut u8 = alloc(layout);
    if base.is_null() {
        return ptr::null_mut();
    }

    // Write header
    (base as *mut AllocHeader).write(AllocHeader { byte_count });
    // Copy data after header
    let data_ptr = base.add(header) as *mut T;
    ptr::copy_nonoverlapping(data.as_ptr(), data_ptr, data.len());

    data_ptr
}

/// Free a buffer allocated by `alloc_buf`. Works for any `T`.
///
/// # Safety
///
/// `ptr` must have been returned by a previous `alloc_buf` call.
#[allow(unsafe_code)]
unsafe fn free_buf<T>(ptr: *mut T) {
    if ptr.is_null() {
        return;
    }
    let header = size_of::<AllocHeader>();
    let base = (ptr as *mut u8).sub(header);
    let byte_count = (base as *const AllocHeader).read().byte_count;

    let layout = Layout::from_size_align(
        header + byte_count,
        align_of::<AllocHeader>().max(align_of::<T>()),
    )
    .expect("invalid layout");
    dealloc(base, layout);
}

// ---------------------------------------------------------------------------
// Public C API
// ---------------------------------------------------------------------------

/// Deprecated — kept for ABI compat. Returns a no-op sentinel.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_init(_k: u32) -> *mut c_void {
    ptr::NonNull::<c_void>::dangling().as_ptr()
}

/// Project an embedding through BioHashing.
///
/// * `seed` — 32-byte seed
/// * `seed_len` — must be 32
/// * `embedding` — input embedding values
/// * `embedding_len` — number of f32 values
/// * `proj_dim` — output dimension (≤ 128)
/// * `out_len` — receives number of f32 values in output
///
/// Returns pointer to projected V_obf (caller must free with `hus_free_buffer`),
/// or NULL on error.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_project(
    seed: *const u8,
    seed_len: usize,
    embedding: *const f32,
    embedding_len: usize,
    proj_dim: u32,
    out_len: *mut usize,
) -> *mut f32 {
    if seed.is_null() || embedding.is_null() || out_len.is_null() {
        set_error("null pointer argument");
        return ptr::null_mut();
    }
    if seed_len != 32 {
        set_error("seed must be exactly 32 bytes");
        return ptr::null_mut();
    }

    let seed_slice = unsafe { core::slice::from_raw_parts(seed, 32) };
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(seed_slice);

    let emb = unsafe { core::slice::from_raw_parts(embedding, embedding_len) };
    let dim = (proj_dim as usize).min(MAX_PROJ_DIM);

    let v_obf = match derive_and_project(&seed_arr, emb, dim) {
        Ok(v) => v,
        Err(e) => {
            set_error(&alloc::format!("{:?}", e));
            return ptr::null_mut();
        }
    };
    unsafe {
        *out_len = v_obf.len();
        alloc_buf(&v_obf)
    }
}

/// Prove a projected vector using Groth16 on BN254.
///
/// * `pk` — serialized Groth16 ProvingKey bytes
/// * `pk_len` — byte count of pk
/// * `v_obf` — projected embedding values
/// * `v_obf_len` — number of f32 values
/// * `binding` — 32 bytes from `hus_proof_binding` (owner key + verifier challenge)
/// * `out_proof` — receives pointer to proof bytes
/// * `out_proof_len` — receives proof byte count
/// * `out_commitment` — receives pointer to 32-byte commitment
/// * `out_commitment_len` — receives 32
/// * `out_v_obf_scaled` — receives pointer to fixed-point i64 V_obf (×10⁶)
/// * `out_v_obf_scaled_len` — receives number of i64 values
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_prove(
    pk: *const u8,
    pk_len: usize,
    v_obf: *const f32,
    v_obf_len: usize,
    binding: *const u8,
    out_proof: *mut *mut u8,
    out_proof_len: *mut usize,
    out_commitment: *mut *mut u8,
    out_commitment_len: *mut usize,
    out_v_obf_scaled: *mut *mut i64,
    out_v_obf_scaled_len: *mut usize,
) -> i32 {
    if pk.is_null()
        || v_obf.is_null()
        || binding.is_null()
        || out_proof.is_null()
        || out_proof_len.is_null()
        || out_commitment.is_null()
        || out_commitment_len.is_null()
        || out_v_obf_scaled.is_null()
        || out_v_obf_scaled_len.is_null()
    {
        set_error("null pointer argument");
        return -1;
    }

    let pk_slice = unsafe { core::slice::from_raw_parts(pk, pk_len) };
    let v = unsafe { core::slice::from_raw_parts(v_obf, v_obf_len) };
    let mut b = [0u8; 32];
    unsafe {
        ptr::copy_nonoverlapping(binding, b.as_mut_ptr(), 32);
    }

    match prove_projected(pk_slice, v, &b) {
        Ok((proof, commitment)) => {
            unsafe {
                *out_proof = alloc_buf(&proof);
                *out_proof_len = proof.len();
                *out_commitment = alloc_buf(&commitment);
                *out_commitment_len = commitment.len();

                // Build scaled V_obf as i64[] ×10⁶ fixed-point (canonical encoding)
                let scaled = crate::v_obf_to_contract(v);
                *out_v_obf_scaled = alloc_buf(&scaled);
                *out_v_obf_scaled_len = scaled.len();
            }
            0
        }
        Err(e) => {
            set_error(&alloc::format!("prove failed: {:?}", e));
            -1
        }
    }
}

/// Verify a Groth16 proof using the serialized VerifyingKey.
///
/// * `vk` — serialized Groth16 VerifyingKey bytes
/// * `vk_len` — byte count of vk
/// * `proof` — proof bytes
/// * `proof_len` — byte count
/// * `commitment` — 32-byte commitment
/// * `commitment_len` — must be 32
/// * `v_obf` — projected embedding
/// * `v_obf_len` — number of f32 values
/// * `binding` — 32 bytes the verifier computed with `hus_proof_binding`
///
/// Returns 1 if valid, 0 if invalid, -1 on error.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_verify(
    vk: *const u8,
    vk_len: usize,
    proof: *const u8,
    proof_len: usize,
    commitment: *const u8,
    commitment_len: usize,
    v_obf: *const f32,
    v_obf_len: usize,
    binding: *const u8,
) -> i32 {
    if vk.is_null()
        || proof.is_null()
        || commitment.is_null()
        || v_obf.is_null()
        || binding.is_null()
    {
        set_error("null pointer argument");
        return -1;
    }
    if commitment_len != 32 {
        set_error("commitment must be exactly 32 bytes");
        return -1;
    }

    let vk_slice = unsafe { core::slice::from_raw_parts(vk, vk_len) };
    let p = unsafe { core::slice::from_raw_parts(proof, proof_len) };
    let mut c = [0u8; 32];
    unsafe {
        ptr::copy_nonoverlapping(commitment, c.as_mut_ptr(), 32);
    }
    let v = unsafe { core::slice::from_raw_parts(v_obf, v_obf_len) };
    let mut b = [0u8; 32];
    unsafe {
        ptr::copy_nonoverlapping(binding, b.as_mut_ptr(), 32);
    }

    // Verify against the canonical fixed-point encoding (v_obf is bound by
    // the proof as a public input).
    let v_contract = crate::v_obf_to_contract(v);
    match verify_projected(vk_slice, p, &c, &v_contract, &b) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(e) => {
            set_error(&alloc::format!("verify failed: {:?}", e));
            -1
        }
    }
}

/// Compute the 32-byte proof binding for an owner key and a verifier
/// challenge (see `prover::proof_binding`). Writes into `out` (32 bytes).
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_proof_binding(
    owner_pubkey: *const u8,
    owner_pubkey_len: usize,
    challenge: *const u8,
    challenge_len: usize,
    out: *mut u8,
) -> i32 {
    if owner_pubkey.is_null() || challenge.is_null() || out.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    let k = unsafe { core::slice::from_raw_parts(owner_pubkey, owner_pubkey_len) };
    let c = unsafe { core::slice::from_raw_parts(challenge, challenge_len) };
    let b = crate::prover::proof_binding(k, c);
    unsafe {
        ptr::copy_nonoverlapping(b.as_ptr(), out, 32);
    }
    0
}

/// Compute the 32-byte challenge the device's hardware attestation must
/// carry for one submission (see `prover::attestation_challenge`).
/// `app_address` is UTF-8; `commitment`, `binding` and `out` are 32 bytes;
/// `v_obf` is the canonical fixed-point vector.
///
/// Returns 0 on success, -1 on error.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_attestation_challenge(
    app_address: *const u8,
    app_address_len: usize,
    modality_id: u8,
    commitment: *const u8,
    v_obf: *const i64,
    v_obf_len: usize,
    proof: *const u8,
    proof_len: usize,
    binding: *const u8,
    out: *mut u8,
) -> i32 {
    if app_address.is_null()
        || commitment.is_null()
        || v_obf.is_null()
        || proof.is_null()
        || binding.is_null()
        || out.is_null()
    {
        set_error("null pointer argument");
        return -1;
    }
    let app = unsafe { core::slice::from_raw_parts(app_address, app_address_len) };
    let app = match core::str::from_utf8(app) {
        Ok(a) => a,
        Err(_) => {
            set_error("app_address is not UTF-8");
            return -1;
        }
    };
    let mut c = [0u8; 32];
    let mut b = [0u8; 32];
    unsafe {
        ptr::copy_nonoverlapping(commitment, c.as_mut_ptr(), 32);
        ptr::copy_nonoverlapping(binding, b.as_mut_ptr(), 32);
    }
    let v = unsafe { core::slice::from_raw_parts(v_obf, v_obf_len) };
    let p = unsafe { core::slice::from_raw_parts(proof, proof_len) };
    let h = crate::prover::attestation_challenge(app, modality_id, &c, v, p, &b);
    unsafe {
        ptr::copy_nonoverlapping(h.as_ptr(), out, 32);
    }
    0
}

/// Free a buffer allocated by any `hus_*` function.
///
/// # Safety
///
/// `ptr` must have been returned by a prior `hus_project`, `hus_prove`, or
/// similar call. Double-free is undefined behaviour.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_free_buffer(ptr: *mut c_void) {
    if !ptr.is_null() {
        unsafe {
            free_buf(ptr);
        }
    }
}

/// Return the last error message. Returns empty string if no error.
/// The returned string is valid until the next `hus_*` call on this thread.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn hus_last_error() -> *const c_char {
    LAST_ERROR.with(|e| {
        let err = e.borrow();
        match err.as_ref() {
            Some(s) => s.as_ptr() as *const c_char,
            None => {
                static EMPTY: [u8; 1] = [0u8];
                EMPTY.as_ptr() as *const c_char
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Proving key and enrolment results. The iris and fingerprint scanner
// sessions return their finished request as JSON from `enrollment_json`.
// ---------------------------------------------------------------------------

/// Load the proving key (must be the key HUS pins, by SHA-256; see
/// `prover::ProverKey`). Returns an opaque handle to free with
/// `hus_prover_key_free`, or NULL on error.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_prover_key_load(bytes: *const u8, len: usize) -> *mut c_void {
    if bytes.is_null() {
        set_error("null pointer argument");
        return ptr::null_mut();
    }
    let b = unsafe { core::slice::from_raw_parts(bytes, len) };
    match crate::prover::ProverKey::load(b) {
        Ok(k) => alloc::boxed::Box::into_raw(alloc::boxed::Box::new(k)) as *mut c_void,
        Err(e) => {
            set_error(&alloc::format!("{e}"));
            ptr::null_mut()
        }
    }
}

#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_prover_key_free(key: *mut c_void) {
    if !key.is_null() {
        drop(unsafe { alloc::boxed::Box::from_raw(key as *mut crate::prover::ProverKey) });
    }
}

fn read_path(path: *const c_char) -> Option<std::vec::Vec<u8>> {
    if path.is_null() {
        set_error("null pointer argument");
        return None;
    }
    #[allow(unsafe_code)]
    let p = match unsafe { std::ffi::CStr::from_ptr(path) }.to_str() {
        Ok(p) => p,
        Err(_) => {
            set_error("path is not UTF-8");
            return None;
        }
    };
    match std::fs::read(p) {
        Ok(b) => Some(b),
        Err(e) => {
            set_error(&alloc::format!("read {p}: {e}"));
            None
        }
    }
}

/// `hus_prover_key_load` from a file (NUL-terminated UTF-8 path), so the
/// app never holds the 17 MB key itself.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_prover_key_load_file(path: *const c_char) -> *mut c_void {
    match read_path(path) {
        Some(b) => hus_prover_key_load(b.as_ptr(), b.len()),
        None => ptr::null_mut(),
    }
}

#[allow(dead_code)]
fn enrollment_json(
    r: Result<crate::enroll::Enrollment, crate::enroll::EnrollError>,
) -> *mut c_char {
    match r {
        Ok(r) => {
            let json = serde_json::json!({
                "modality_id": r.modality_id,
                "commitment": hex::encode(r.commitment),
                "v_obf": r.v_obf,
                "proof": hex::encode(&r.proof),
                "binding": hex::encode(r.binding),
                "attestation_challenge": hex::encode(r.attestation_challenge),
            });
            match std::ffi::CString::new(json.to_string()) {
                Ok(c) => c.into_raw(),
                Err(_) => {
                    set_error("result encoding failed");
                    ptr::null_mut()
                }
            }
        }
        Err(e) => {
            set_error(&alloc::format!("{e}"));
            ptr::null_mut()
        }
    }
}

/// Free a string returned by an enrolment session.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_free_string(s: *mut c_char) {
    if !s.is_null() {
        drop(unsafe { std::ffi::CString::from_raw(s) });
    }
}

// ---------------------------------------------------------------------------
// The enrolment station (`station::seal_enrolment`)
// ---------------------------------------------------------------------------

/// Seal one enrolment at the station: liveness, iris codes, lens check,
/// finger templates, capture report, encryption to the registry key.
///
/// * `nonce` — the session's 32-byte nonce (it fixed the light schedule)
/// * `frame_ms` — time between iris frames
/// * `width`, `height` — iris frame size (8-bit grey, row-major)
/// * `eye0`, `eye0_frames` / `eye1`, `eye1_frames` — each eye's reflex
///   session, `frames · width · height` bytes, in order
/// * `finger_w`, `finger_h`, `fingers`, `finger_count` — finger images,
///   `finger_count · finger_w · finger_h` bytes; `finger_present[k]` is 0
///   for a finger declared missing (its bytes are ignored)
/// * `agent_flag` — 1 if the agent asks for the full comparison
/// * `identity` — 32-byte identity commitment
/// * `registry` — 64-byte registry address (dapp id ‖ account)
/// * `pk`, `pk_len` — the registry's public key (`pk.bin`)
/// * `out_record`, `out_record_len` — receive the record to upload
///   (`identity ‖ report ‖ encrypted record`); free with `hus_free_buffer`
/// * `out_commitment` — caller's 32-byte buffer, receives the record commitment
/// * `out_reasons` — receives the report's reasons byte (0: iris screen only)
///
/// Returns 0 on success, -1 on error (`hus_last_error`): a failed reflex
/// or an unreadable finger means re-scan with a fresh nonce.
#[no_mangle]
#[allow(unsafe_code, clippy::too_many_arguments)]
pub extern "C" fn hus_station_seal(
    nonce: *const u8,
    frame_ms: u32,
    width: u32,
    height: u32,
    eye0: *const u8,
    eye0_frames: u32,
    eye1: *const u8,
    eye1_frames: u32,
    finger_w: u32,
    finger_h: u32,
    fingers: *const u8,
    finger_count: u32,
    finger_present: *const u8,
    agent_flag: u8,
    identity: *const u8,
    registry: *const u8,
    pk: *const u8,
    pk_len: usize,
    out_record: *mut *mut u8,
    out_record_len: *mut usize,
    out_commitment: *mut u8,
    out_reasons: *mut u8,
) -> i32 {
    use crate::fingerprint::FingerImage;
    use crate::iris::GrayImage;
    use crate::station::{seal_enrolment, StationInput};
    let ptrs_ok = [nonce, eye0, eye1, identity, registry, pk]
        .iter()
        .all(|p| !p.is_null())
        && !out_record.is_null()
        && !out_record_len.is_null()
        && !out_commitment.is_null()
        && !out_reasons.is_null()
        && (finger_count == 0 || (!fingers.is_null() && !finger_present.is_null()));
    if !ptrs_ok {
        set_error("null pointer argument");
        return -1;
    }
    let (w, h) = (width as usize, height as usize);
    let (fw, fh) = (finger_w as usize, finger_h as usize);
    let n_fingers = finger_count as usize;
    let (nonce, identity, registry, pk_b, eye0_b, eye1_b, fingers_b, present) = unsafe {
        (
            core::slice::from_raw_parts(nonce, 32),
            core::slice::from_raw_parts(identity, 32),
            core::slice::from_raw_parts(registry, 64),
            core::slice::from_raw_parts(pk, pk_len),
            core::slice::from_raw_parts(eye0, eye0_frames as usize * w * h),
            core::slice::from_raw_parts(eye1, eye1_frames as usize * w * h),
            if n_fingers == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(fingers, n_fingers * fw * fh)
            },
            if n_fingers == 0 {
                &[][..]
            } else {
                core::slice::from_raw_parts(finger_present, n_fingers)
            },
        )
    };
    let Some(pk) = crate::lattice::capsule::PublicKey::from_bytes(pk_b) else {
        set_error("bad public key");
        return -1;
    };
    fn frames(
        b: &[u8],
        w: usize,
        h: usize,
    ) -> Result<alloc::vec::Vec<GrayImage<'_>>, alloc::string::String> {
        b.chunks_exact(w * h)
            .map(|f| GrayImage::new(w, h, f).map_err(|e| alloc::format!("iris frame: {e}")))
            .collect()
    }
    let (e0, e1) = match (frames(eye0_b, w, h), frames(eye1_b, w, h)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            set_error(&e);
            return -1;
        }
    };
    let mut finger_imgs = alloc::vec::Vec::with_capacity(n_fingers);
    for k in 0..n_fingers {
        if present[k] == 0 {
            finger_imgs.push(None);
            continue;
        }
        match FingerImage::new(fw, fh, &fingers_b[k * fw * fh..(k + 1) * fw * fh]) {
            Ok(img) => finger_imgs.push(Some(img)),
            Err(e) => {
                set_error(&alloc::format!("finger {k}: {e:?}"));
                return -1;
            }
        }
    }
    let input = StationInput {
        session_nonce: nonce.try_into().unwrap(),
        frame_ms,
        eyes: [&e0, &e1],
        fingers: &finger_imgs,
        agent_flag: agent_flag != 0,
    };
    let layout = crate::mpc::job::Layout {
        fingers: n_fingers,
        ..Default::default()
    };
    let cipher = crate::cipher::RecordCipher::RECORDS;
    let result = seal_enrolment(
        &input,
        &layout,
        identity.try_into().unwrap(),
        registry.try_into().unwrap(),
        &pk,
        &cipher,
        &mut rand::rngs::OsRng,
    );
    match result {
        Ok(s) => unsafe {
            core::ptr::copy_nonoverlapping(s.commitment.as_ptr(), out_commitment, 32);
            *out_reasons = s.report.reasons;
            *out_record_len = s.record.len();
            *out_record = alloc_buf(&s.record);
            0
        },
        Err(e) => {
            set_error(&alloc::format!("{e:?}"));
            -1
        }
    }
}

/// The challenge the station's device attestation and the agent's
/// signature must carry for a record: `station::station_challenge`.
/// `registry` 64 bytes, `commitment` 32 bytes, `out` a caller's 32-byte
/// buffer. Returns 0, or -1 on a null pointer.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_station_challenge(
    registry: *const u8,
    commitment: *const u8,
    out: *mut u8,
) -> i32 {
    if registry.is_null() || commitment.is_null() || out.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    let (r, c) = unsafe {
        (
            core::slice::from_raw_parts(registry, 64),
            core::slice::from_raw_parts(commitment, 32),
        )
    };
    let ch = crate::station::station_challenge(r.try_into().unwrap(), c.try_into().unwrap());
    unsafe { core::ptr::copy_nonoverlapping(ch.as_ptr(), out, 32) };
    0
}

/// The identity commitment of the person with `seed` for the registry at
/// `registry` (`membership::secret_for`, `membership::commitment`): what the
/// station puts in a record and that registry enrols. It differs in every
/// registry. `seed` and `out` are 32 bytes, `registry` 64 (dapp id ‖ account
/// id). Returns 0, or -1 on a null pointer.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_identity_commitment(
    seed: *const u8,
    registry: *const u8,
    out: *mut u8,
) -> i32 {
    if seed.is_null() || registry.is_null() || out.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    let secret = crate::membership::secret_for(&arr32(seed), &arr64(registry));
    let c = crate::membership::commitment(&secret);
    unsafe { core::ptr::copy_nonoverlapping(c.as_ptr(), out, 32) };
    0
}

// ---------------------------------------------------------------------------
// The HUS app's chain reads (`crate::app`)
// ---------------------------------------------------------------------------

/// `len` bytes at `p`, or an empty slice for `len == 0`.
#[allow(unsafe_code)]
fn bytes<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(p, len) }
    }
}

#[allow(unsafe_code)]
fn arr32(p: *const u8) -> [u8; 32] {
    unsafe { core::slice::from_raw_parts(p, 32) }
        .try_into()
        .unwrap()
}

/// The contract data of a Block Manager account (`GET /v2/account`, its
/// `boc` base64-decoded): `crate::app::account_data`. On success
/// `*out_data`/`*out_len` receive the data (free with `hus_free_buffer`).
/// Returns 0, or -1 (`hus_last_error`), e.g. for an inactive account.
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_account_data(
    payload: *const u8,
    payload_len: usize,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if (payload.is_null() && payload_len > 0) || out_data.is_null() || out_len.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    match crate::app::account_data(bytes(payload, payload_len)) {
        Ok(d) => unsafe {
            *out_data = alloc_buf(&d);
            *out_len = d.len();
            0
        },
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

#[allow(unsafe_code)]
fn arr64(p: *const u8) -> [u8; 64] {
    unsafe { core::slice::from_raw_parts(p, 64) }
        .try_into()
        .unwrap()
}

/// The caller's package (UTF-8, `package_len` bytes) and `cert_count`
/// certificate digests (32 bytes each), or None if the package isn't UTF-8.
#[allow(unsafe_code)]
fn caller_parts<'a>(
    package: *const u8,
    package_len: usize,
    certs: *const u8,
    cert_count: usize,
) -> Option<(&'a str, alloc::vec::Vec<[u8; 32]>)> {
    let name = core::str::from_utf8(bytes(package, package_len)).ok()?;
    let certs = bytes(certs, 32 * cert_count)
        .chunks_exact(32)
        .map(|c| c.try_into().unwrap())
        .collect();
    Some((name, certs))
}

/// Whether the app `package` (UTF-8), signed with any of the `cert_count`
/// certificates whose SHA-256 digests are at `certs`, is the app the
/// registry with contract data `state` is bound to:
/// `crate::app::caller_allowed`. Check it before anything else.
/// Returns 1 (allowed), 0 (not), or -1 (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_app_caller_allowed(
    state: *const u8,
    state_len: usize,
    package: *const u8,
    package_len: usize,
    certs: *const u8,
    cert_count: usize,
) -> i32 {
    if (state.is_null() && state_len > 0)
        || (package.is_null() && package_len > 0)
        || (certs.is_null() && cert_count > 0)
    {
        set_error("null pointer argument");
        return -1;
    }
    let Some((name, certs)) = caller_parts(package, package_len, certs, cert_count) else {
        set_error("the package name is not UTF-8");
        return -1;
    };
    let caller = crate::app::Caller {
        package: name,
        certs: &certs,
    };
    match crate::app::caller_allowed(bytes(state, state_len), &caller) {
        Ok(ok) => ok as i32,
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

/// Bytes `hus_app_status` writes.
pub const HUS_APP_STATUS_LEN: usize = 98;

/// Where the person with identity `seed` stands in the registry at `me`
/// (dapp id ‖ account id, 64 bytes) whose contract data is `state`:
/// `crate::app::status`. Writes 98 bytes to `out`: scope (32) ‖ enrolled
/// (1: 0/1) ‖ nullifier (32) ‖ signed up (1: 0/1) ‖ the signal it signed up
/// with (32, zero if none). Returns 0, or -1 (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_app_status(
    seed: *const u8,
    state: *const u8,
    state_len: usize,
    me: *const u8,
    out: *mut u8,
) -> i32 {
    if seed.is_null() || (state.is_null() && state_len > 0) || me.is_null() || out.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    match crate::app::status(&arr32(seed), bytes(state, state_len), &arr64(me)) {
        Ok(s) => {
            let mut b = [0u8; HUS_APP_STATUS_LEN];
            b[..32].copy_from_slice(&s.scope);
            b[32] = s.enrolled as u8;
            b[33..65].copy_from_slice(&s.nullifier);
            if let Some(signal) = s.signed_up {
                b[65] = 1;
                b[66..].copy_from_slice(&signal);
            }
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
            0
        }
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

/// The `registry.signup` body for the person with identity `seed`, bound to
/// `signal` (32 bytes), for the registry at `me` (64 bytes) whose contract
/// data is `state`, if the caller (as for `hus_app_caller_allowed`) is its
/// app: `crate::app::signup`. `entropy` is 32 fresh random bytes for the
/// proof's masking. On success `*out_body`/`*out_len` receive the body
/// (free with `hus_free_buffer`). Returns 0; 1 if the person isn't
/// enrolled; 2 if their nullifier already signed up; 3 if the caller isn't
/// the registry's app (checked first); -1 on an error (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_app_signup(
    seed: *const u8,
    state: *const u8,
    state_len: usize,
    me: *const u8,
    package: *const u8,
    package_len: usize,
    certs: *const u8,
    cert_count: usize,
    signal: *const u8,
    entropy: *const u8,
    out_body: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if seed.is_null()
        || (state.is_null() && state_len > 0)
        || me.is_null()
        || (package.is_null() && package_len > 0)
        || (certs.is_null() && cert_count > 0)
        || signal.is_null()
        || entropy.is_null()
        || out_body.is_null()
        || out_len.is_null()
    {
        set_error("null pointer argument");
        return -1;
    }
    let Some((name, certs)) = caller_parts(package, package_len, certs, cert_count) else {
        set_error("the package name is not UTF-8");
        return -1;
    };
    let caller = crate::app::Caller {
        package: name,
        certs: &certs,
    };
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(arr32(entropy));
    let made = crate::app::signup(
        &arr32(seed),
        bytes(state, state_len),
        &arr64(me),
        &caller,
        &arr32(signal),
        &mut rng,
    );
    signup_result(made, out_body, out_len)
}

/// Hands a sign-up body out, or the code of why there is none.
#[allow(unsafe_code)]
fn signup_result(
    made: Result<alloc::vec::Vec<u8>, crate::app::SignupRefused>,
    out_body: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    use crate::app::SignupRefused;
    match made {
        Ok(body) => unsafe {
            *out_body = alloc_buf(&body);
            *out_len = body.len();
            0
        },
        Err(SignupRefused::NotEnrolled) => {
            set_error("not enrolled in this registry");
            1
        }
        Err(SignupRefused::AlreadySignedUp(_)) => {
            set_error("already signed up in this registry");
            2
        }
        Err(SignupRefused::WrongApp) => {
            set_error("this app may not ask for sign-ups to this registry");
            3
        }
        Err(SignupRefused::Error(e)) => {
            set_error(&e);
            -1
        }
    }
}

/// Bytes `hus_registry_info` writes.
pub const HUS_REGISTRY_INFO_LEN: usize = 69;

/// Whom the registry with contract data `state` serves: `crate::app::info`.
/// Writes 69 bytes to `out`: bound to a contract (1: 0 = to an app) ‖ the
/// contract's address (64, zero for an app) ‖ the earliest block time of an
/// approved code change (u32 LE, 0 = none). Returns 0, or -1
/// (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_registry_info(state: *const u8, state_len: usize, out: *mut u8) -> i32 {
    if (state.is_null() && state_len > 0) || out.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    match crate::app::info(bytes(state, state_len)) {
        Ok(i) => {
            let mut b = [0u8; HUS_REGISTRY_INFO_LEN];
            if let Some(c) = i.consumer {
                b[0] = 1;
                b[1..65].copy_from_slice(&c);
            }
            b[65..].copy_from_slice(&i.upgrade_at.unwrap_or(0).to_le_bytes());
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
            0
        }
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

/// Where the person with identity `seed` stands in the contract-bound
/// registry at `me`, seen from `account` (64 bytes each):
/// `crate::app::link_status`. Writes 34 bytes to `out`: enrolled (1: 0/1) ‖
/// link (1: 0 = none, 1 = to `account`, 2 = to another account) ‖ nullifier
/// (32). Returns 0, or -1 (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_app_link_status(
    seed: *const u8,
    state: *const u8,
    state_len: usize,
    me: *const u8,
    account: *const u8,
    out: *mut u8,
) -> i32 {
    if seed.is_null()
        || (state.is_null() && state_len > 0)
        || me.is_null()
        || account.is_null()
        || out.is_null()
    {
        set_error("null pointer argument");
        return -1;
    }
    match crate::app::link_status(&arr32(seed), bytes(state, state_len), &arr64(me)) {
        Ok(s) => {
            let mut b = [0u8; 34];
            b[0] = s.enrolled as u8;
            b[1] = match s.link {
                None => 0,
                Some(l) if l.is_to(&arr64(account)) => 1,
                Some(_) => 2,
            };
            b[2..].copy_from_slice(&s.nullifier);
            unsafe { core::ptr::copy_nonoverlapping(b.as_ptr(), out, b.len()) };
            0
        }
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

/// The `registry.signup` body that puts the person with identity `seed` on
/// `account` (64 bytes) in the contract-bound registry at `me` (64 bytes):
/// `crate::app::link`. Call it only after the person approved the account.
/// `entropy`, `out_body` and `out_len` as for `hus_app_signup`. Returns 0; 1
/// if the person isn't enrolled; 3 if the registry is bound to an app; -1 on
/// an error (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_app_link(
    seed: *const u8,
    state: *const u8,
    state_len: usize,
    me: *const u8,
    account: *const u8,
    entropy: *const u8,
    out_body: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if seed.is_null()
        || (state.is_null() && state_len > 0)
        || me.is_null()
        || account.is_null()
        || entropy.is_null()
        || out_body.is_null()
        || out_len.is_null()
    {
        set_error("null pointer argument");
        return -1;
    }
    let mut rng = <rand::rngs::StdRng as rand::SeedableRng>::from_seed(arr32(entropy));
    let made = crate::app::link(
        &arr32(seed),
        bytes(state, state_len),
        &arr64(me),
        &arr64(account),
        &mut rng,
    );
    signup_result(made, out_body, out_len)
}

/// Whether the registry with contract data `state` logs the sign-up
/// (`nullifier`, `signal`), 32 bytes each: `crate::app::landed`.
/// Returns 1 (landed), 0 (not), or -1 (`hus_last_error`).
#[no_mangle]
#[allow(unsafe_code)]
pub extern "C" fn hus_signup_landed(
    state: *const u8,
    state_len: usize,
    nullifier: *const u8,
    signal: *const u8,
) -> i32 {
    if (state.is_null() && state_len > 0) || nullifier.is_null() || signal.is_null() {
        set_error("null pointer argument");
        return -1;
    }
    match crate::app::landed(bytes(state, state_len), &arr32(nullifier), &arr32(signal)) {
        Ok(l) => l as i32,
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;

    fn pk_handle() -> *mut c_void {
        let b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../keep/pk.bin")).unwrap();
        let k = hus_prover_key_load(b.as_ptr(), b.len());
        assert!(!k.is_null());
        k
    }

    #[test]
    fn the_prover_key_must_be_the_pinned_one() {
        let junk = [0u8; 64];
        assert!(hus_prover_key_load(junk.as_ptr(), junk.len()).is_null());
    }

    #[test]
    #[ignore = "needs keep/pk.bin, a local proving key not in the repo"]
    fn the_pinned_prover_key_loads_and_frees() {
        hus_prover_key_free(pk_handle());
        hus_prover_key_free(ptr::null_mut());
    }
}
