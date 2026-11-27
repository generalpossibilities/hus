//! BN254 scalar field (Fr) in Montgomery form, 4 × 64-bit limbs, no_std.

/// r = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001
pub const MODULUS: [u64; 4] = [0x43e1f593f0000001, 0x2833e84879b97091, 0xb85045b68181585d, 0x30644e72e131a029];
/// −r⁻¹ mod 2⁶⁴
const INV: u64 = 0xc2e1f593efffffff;
/// 2⁵¹² mod r, to enter Montgomery form.
const R2: [u64; 4] = [0x1bb8e645ae216da7, 0x53fe3ab1e35c59e3, 0x8c49833d53bb8085, 0x0216d0b17f4e44a5];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Fr(pub [u64; 4]);

pub const R2_FR: Fr = Fr(R2);

#[inline(always)]
fn mac(a: u64, b: u64, c: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) * (c as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

#[inline(always)]
fn adc(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let t = (a as u128) + (b as u128) + (carry as u128);
    (t as u64, (t >> 64) as u64)
}

#[inline(always)]
fn sbb(a: u64, b: u64, borrow: u64) -> (u64, u64) {
    let t = (a as u128).wrapping_sub((b as u128) + ((borrow >> 63) as u128));
    (t as u64, (t >> 64) as u64)
}

/// x − r if x ≥ r, else x (x < 2r).
#[inline(always)]
fn reduce_once(x: [u64; 4]) -> [u64; 4] {
    let (d0, b) = sbb(x[0], MODULUS[0], 0);
    let (d1, b) = sbb(x[1], MODULUS[1], b);
    let (d2, b) = sbb(x[2], MODULUS[2], b);
    let (d3, b) = sbb(x[3], MODULUS[3], b);
    // b is all ones if x < r: add r back.
    let (d0, c) = adc(d0, MODULUS[0] & b, 0);
    let (d1, c) = adc(d1, MODULUS[1] & b, c);
    let (d2, c) = adc(d2, MODULUS[2] & b, c);
    let (d3, _) = adc(d3, MODULUS[3] & b, c);
    [d0, d1, d2, d3]
}

impl Fr {
    pub const ZERO: Fr = Fr([0; 4]);

    #[inline(always)]
    pub fn add(&self, o: &Fr) -> Fr {
        let (d0, c) = adc(self.0[0], o.0[0], 0);
        let (d1, c) = adc(self.0[1], o.0[1], c);
        let (d2, c) = adc(self.0[2], o.0[2], c);
        let (d3, _) = adc(self.0[3], o.0[3], c);
        Fr(reduce_once([d0, d1, d2, d3]))
    }

    #[inline(never)]
    pub fn mul(&self, o: &Fr) -> Fr {
        let (a, b) = (&self.0, &o.0);
        let (r0, carry) = mac(0, a[0], b[0], 0);
        let (r1, carry) = mac(0, a[0], b[1], carry);
        let (r2, carry) = mac(0, a[0], b[2], carry);
        let (r3, r4) = mac(0, a[0], b[3], carry);
        let (r1, carry) = mac(r1, a[1], b[0], 0);
        let (r2, carry) = mac(r2, a[1], b[1], carry);
        let (r3, carry) = mac(r3, a[1], b[2], carry);
        let (r4, r5) = mac(r4, a[1], b[3], carry);
        let (r2, carry) = mac(r2, a[2], b[0], 0);
        let (r3, carry) = mac(r3, a[2], b[1], carry);
        let (r4, carry) = mac(r4, a[2], b[2], carry);
        let (r5, r6) = mac(r5, a[2], b[3], carry);
        let (r3, carry) = mac(r3, a[3], b[0], 0);
        let (r4, carry) = mac(r4, a[3], b[1], carry);
        let (r5, carry) = mac(r5, a[3], b[2], carry);
        let (r6, r7) = mac(r6, a[3], b[3], carry);
        let m = &MODULUS;
        let k = r0.wrapping_mul(INV);
        let (_, carry) = mac(r0, k, m[0], 0);
        let (r1, carry) = mac(r1, k, m[1], carry);
        let (r2, carry) = mac(r2, k, m[2], carry);
        let (r3, carry) = mac(r3, k, m[3], carry);
        let (r4, carry2) = adc(r4, 0, carry);
        let k = r1.wrapping_mul(INV);
        let (_, carry) = mac(r1, k, m[0], 0);
        let (r2, carry) = mac(r2, k, m[1], carry);
        let (r3, carry) = mac(r3, k, m[2], carry);
        let (r4, carry) = mac(r4, k, m[3], carry);
        let (r5, carry2) = adc(r5, carry2, carry);
        let k = r2.wrapping_mul(INV);
        let (_, carry) = mac(r2, k, m[0], 0);
        let (r3, carry) = mac(r3, k, m[1], carry);
        let (r4, carry) = mac(r4, k, m[2], carry);
        let (r5, carry) = mac(r5, k, m[3], carry);
        let (r6, carry2) = adc(r6, carry2, carry);
        let k = r3.wrapping_mul(INV);
        let (_, carry) = mac(r3, k, m[0], 0);
        let (r4, carry) = mac(r4, k, m[1], carry);
        let (r5, carry) = mac(r5, k, m[2], carry);
        let (r6, carry) = mac(r6, k, m[3], carry);
        let (r7, _) = adc(r7, carry2, carry);
        Fr(reduce_once([r4, r5, r6, r7]))
    }

    /// From 32 canonical little-endian bytes (must be < r).
    pub fn from_le(b: &[u8; 32]) -> Fr {
        let mut l = [0u64; 4];
        for (i, w) in l.iter_mut().enumerate() {
            *w = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        }
        Fr(l).mul(&Fr(R2))
    }

    /// From 32 little-endian bytes, or `None` unless the value is < r
    /// (canonical, as halo2 encodes field elements).
    pub fn from_le_canonical(b: &[u8; 32]) -> Option<Fr> {
        let mut l = [0u64; 4];
        for (i, w) in l.iter_mut().enumerate() {
            *w = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
        }
        for i in (0..4).rev() {
            if l[i] != MODULUS[i] {
                return if l[i] < MODULUS[i] { Some(Fr(l).mul(&Fr(R2))) } else { None };
            }
        }
        None
    }

    pub fn from_u64(v: u64) -> Fr {
        Fr([v, 0, 0, 0]).mul(&Fr(R2))
    }

    pub fn to_le(&self) -> [u8; 32] {
        let c = self.mul(&Fr([1, 0, 0, 0]));
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&c.0[i].to_le_bytes());
        }
        out
    }
}
