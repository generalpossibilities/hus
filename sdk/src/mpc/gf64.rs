//! The field GF(2⁶⁴) = GF(2)[x] / (x⁶⁴ + x⁴ + x³ + x + 1), for the
//! zero-knowledge verification of AND gates ([`super::dzk`]). Elements are
//! `u64` bit patterns; addition is XOR. Multiplication uses the CPU's
//! carry-less multiply (`pclmulqdq`) when it has one, and a portable
//! shift-and-add otherwise; both give the same results.

/// Reduce a 128-bit carry-less product modulo x⁶⁴ + x⁴ + x³ + x + 1.
#[inline]
fn reduce(lo: u64, hi: u64) -> u64 {
    // hi·x⁶⁴ ≡ hi·(x⁴ + x³ + x + 1); the bits shifted out reduce once more.
    let t = (hi >> 63) ^ (hi >> 61) ^ (hi >> 60);
    let h = hi ^ t;
    lo ^ h ^ (h << 1) ^ (h << 3) ^ (h << 4)
}

#[inline]
fn clmul_soft(a: u64, b: u64) -> (u64, u64) {
    let (mut lo, mut hi) = (0u64, 0u64);
    for i in 0..64 {
        if b >> i & 1 == 1 {
            lo ^= a << i;
            if i > 0 {
                hi ^= a >> (64 - i);
            }
        }
    }
    (lo, hi)
}

// The crate denies unsafe code; this intrinsic wrapper and its one call
// site are the only exceptions. Calling it is sound only on a CPU with
// `pclmulqdq`, which `mul` checks at run time first.
#[cfg(all(target_arch = "x86_64", not(target_feature = "pclmulqdq")))]
#[allow(unsafe_code)]
#[target_feature(enable = "pclmulqdq", enable = "sse2")]
unsafe fn clmul_hw(a: u64, b: u64) -> (u64, u64) {
    use core::arch::x86_64::*;
    let p = _mm_clmulepi64_si128(
        _mm_set_epi64x(0, a as i64),
        _mm_set_epi64x(0, b as i64),
        0x00,
    );
    let lo = _mm_cvtsi128_si64(p) as u64;
    let hi = _mm_cvtsi128_si64(_mm_unpackhi_epi64(p, p)) as u64;
    (lo, hi)
}

#[cfg(all(target_arch = "x86_64", not(target_feature = "pclmulqdq")))]
#[inline]
fn has_clmul() -> bool {
    #[cfg(all(target_arch = "x86_64", feature = "std"))]
    {
        std::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(not(all(target_arch = "x86_64", feature = "std")))]
    {
        false
    }
}

/// `a · b` in GF(2⁶⁴). Built with `pclmulqdq` enabled (the workspace's
/// `.cargo/config.toml` does this for x86-64), it is a few inlined
/// instructions; otherwise the CPU is checked at run time.
#[cfg(all(target_arch = "x86_64", target_feature = "pclmulqdq"))]
#[inline(always)]
pub fn mul(a: u64, b: u64) -> u64 {
    use core::arch::x86_64::*;
    // SAFETY: the build enables pclmulqdq (cfg above), so the intrinsics
    // exist on every CPU this binary may run on.
    #[allow(unsafe_code)]
    let (lo, hi) = unsafe {
        let p = _mm_clmulepi64_si128(
            _mm_set_epi64x(0, a as i64),
            _mm_set_epi64x(0, b as i64),
            0x00,
        );
        (
            _mm_cvtsi128_si64(p) as u64,
            _mm_cvtsi128_si64(_mm_unpackhi_epi64(p, p)) as u64,
        )
    };
    reduce(lo, hi)
}

/// `a · b` in GF(2⁶⁴), checking the CPU at run time.
#[cfg(not(all(target_arch = "x86_64", target_feature = "pclmulqdq")))]
#[inline]
pub fn mul(a: u64, b: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        if has_clmul() {
            // SAFETY: the CPU supports pclmulqdq (checked just above).
            #[allow(unsafe_code)]
            let (lo, hi) = unsafe { clmul_hw(a, b) };
            return reduce(lo, hi);
        }
    }
    let (lo, hi) = clmul_soft(a, b);
    reduce(lo, hi)
}

/// The portable multiplication, for tests against the hardware path.
pub fn mul_portable(a: u64, b: u64) -> u64 {
    let (lo, hi) = clmul_soft(a, b);
    reduce(lo, hi)
}

/// `a⁻¹` (a ≠ 0), as `a^(2⁶⁴ − 2)`.
pub fn inv(a: u64) -> u64 {
    assert_ne!(a, 0, "zero has no inverse");
    // 2⁶⁴ − 2 = 0b111…10: square and multiply.
    let mut result = 1u64;
    let mut base = a;
    let mut e: u64 = u64::MAX - 1;
    while e > 0 {
        if e & 1 == 1 {
            result = mul(result, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{Rng, SeedableRng};

    #[test]
    fn field_laws_and_both_multiplications_agree() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        for _ in 0..2000 {
            let (a, b, c): (u64, u64, u64) = (rng.gen(), rng.gen(), rng.gen());
            assert_eq!(mul(a, b), mul_portable(a, b));
            assert_eq!(mul(a, b), mul(b, a));
            assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
            assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
            if a != 0 {
                assert_eq!(mul(a, inv(a)), 1);
            }
        }
        // x⁶³ · x = x⁶⁴ = x⁴ + x³ + x + 1.
        assert_eq!(mul(1 << 63, 2), 0b11011);
        assert_eq!(mul(1, 0xdead_beef), 0xdead_beef);
    }
}

#[cfg(test)]
mod bench {
    #[test]
    #[ignore = "measurement"]
    fn multiplications_per_second() {
        let n = 20_000_000u64;
        let t = std::time::Instant::now();
        let mut acc = 0x1234_5678_9abc_def1u64;
        for i in 0..n {
            acc = super::mul(acc, i | 1) ^ i;
        }
        let hw = t.elapsed().as_secs_f64();
        let t = std::time::Instant::now();
        let mut acc2 = acc;
        for i in 0..n / 10 {
            acc2 = super::mul_portable(acc2, i | 1) ^ i;
        }
        let sw = t.elapsed().as_secs_f64() * 10.0;
        let a: Vec<u64> = (0..1_000_000u64)
            .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15))
            .collect();
        let t = std::time::Instant::now();
        let mut s = 0u64;
        for _ in 0..20 {
            for w in a.windows(2) {
                s ^= super::mul(w[0], w[1]);
            }
        }
        let tp = t.elapsed().as_secs_f64() / (20.0 * 999_999.0);
        std::println!(
            "{:.2} ns per dependent mul, {:.2} ns per independent mul, {:.2} ns portable ({acc2:x} {s:x}); pclmulqdq at build time: {}",
            hw * 1e9 / n as f64,
            tp * 1e9,
            sw * 1e9 / n as f64,
            cfg!(target_feature = "pclmulqdq")
        );
    }
}
