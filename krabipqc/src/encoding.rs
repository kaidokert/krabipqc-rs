//! ML-DSA byte / bit encoding (FIPS 204 §7).
//!
//! Three families:
//!
//! * Bit packers / unpackers: [`simple_bit_pack`] / [`simple_bit_unpack`]
//!   for unsigned ranges, [`bit_pack`] / [`bit_unpack`] for centered
//!   ranges via [`crate::sampling::bit_unpack_signed`].
//! * Public/secret-key codecs: [`pk_encode`], [`sk_encode`]. Sign streams
//!   z + hint directly into the sig buffer rather than going through a
//!   `sig_encode` round-trip.
//! * Verify-side streaming accessors: [`pk_t1_row`], [`sig_z_row`],
//!   [`sig_hint`]. Let verify read one polynomial or one hint row at a
//!   time without materializing a full `PolyVec<K>` scratch.

use crate::params::{D, N, Params, Q, to_signed};
use crate::poly::Poly;
use crate::polyvec::PolyVec;
use crate::sampling::bit_unpack_signed;

/// Out-of-range slice access while encoding or decoding, or a value
/// outside its valid range surfaced by an input-validation check
/// (e.g. FIPS 203 §7.2 encapsulation-key modulus check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    BufferTooSmall,
    /// A decoded coefficient was not in canonical range (e.g. ≥ q for
    /// a 12-bit-packed ML-KEM `t_hat`).
    NotCanonical,
}

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EncodeError::BufferTooSmall => f.write_str("buffer too small"),
            EncodeError::NotCanonical => f.write_str("non-canonical encoding"),
        }
    }
}

impl core::error::Error for EncodeError {}

/// `ceil(log2(a+1))` — minimum unsigned bit count for representing `a`.
#[inline]
pub(crate) const fn bitlen(mut a: u32) -> usize {
    let mut n = 0;
    while a > 0 {
        n += 1;
        a >>= 1;
    }
    n
}

/// SimpleBitPack (FIPS 204 Alg 16). Output length: `32 * c_bits` bytes.
pub(crate) fn simple_bit_pack(
    p: &Poly<u32>,
    c_bits: usize,
    out: &mut [u8],
) -> Result<(), EncodeError> {
    out.fill(0);
    let mut acc: u64 = 0;
    let mut bits_in_acc: u32 = 0;
    let mut byte_idx = 0;
    for &coef in &p.coeffs {
        acc |= (coef as u64) << bits_in_acc;
        bits_in_acc += c_bits as u32;
        while bits_in_acc >= 8 {
            *out.get_mut(byte_idx).ok_or(EncodeError::BufferTooSmall)? = acc as u8;
            byte_idx += 1;
            acc >>= 8;
            bits_in_acc -= 8;
        }
    }
    if bits_in_acc > 0 {
        *out.get_mut(byte_idx).ok_or(EncodeError::BufferTooSmall)? = acc as u8;
    }
    Ok(())
}

/// SimpleBitUnpack (FIPS 204 Alg 18): inverse of [`simple_bit_pack`].
pub(crate) fn simple_bit_unpack(bytes: &[u8], c_bits: usize) -> Result<Poly<u32>, EncodeError> {
    let mut out = Poly::<u32>::zero();
    let mask = (1u32 << c_bits) - 1;
    let mut acc: u64 = 0;
    let mut bits_in_acc: u32 = 0;
    let mut byte_idx = 0;
    for j in 0..N {
        while bits_in_acc < c_bits as u32 {
            let byte = *bytes.get(byte_idx).ok_or(EncodeError::BufferTooSmall)?;
            acc |= (byte as u64) << bits_in_acc;
            byte_idx += 1;
            bits_in_acc += 8;
        }
        out.coeffs[j] = (acc as u32) & mask;
        acc >>= c_bits;
        bits_in_acc -= c_bits as u32;
    }
    Ok(out)
}

/// BitUnpack (FIPS 204 Alg 19).
pub(crate) fn bit_unpack(bytes: &[u8], b: u32, c_bits: usize) -> Result<Poly<u32>, EncodeError> {
    bit_unpack_signed(bytes, b, c_bits)
}

/// BitPack (FIPS 204 Alg 17): pack 256 canonical-Z_q coefficients with
/// centered values in `[-a, b]` using `c = bitlen(a + b)` bits each.
/// Each coefficient is stored as `zp = b - centered ∈ [0, a + b]`;
/// the FIPS `a` argument is implicit since the caller computes
/// `c_bits` from `bitlen(a + b)` and we only need `b` to recover the
/// centered value.
pub(crate) fn bit_pack(
    p: &Poly<u32>,
    b: u32,
    c_bits: usize,
    out: &mut [u8],
) -> Result<(), EncodeError> {
    out.fill(0);
    let mut acc: u64 = 0;
    let mut bits_in_acc: u32 = 0;
    let mut byte_idx = 0;
    for &canon in &p.coeffs {
        let centered = to_signed(canon, Q) as i64;
        let zp = (b as i64) - centered;
        acc |= (zp as u64) << bits_in_acc;
        bits_in_acc += c_bits as u32;
        while bits_in_acc >= 8 {
            *out.get_mut(byte_idx).ok_or(EncodeError::BufferTooSmall)? = acc as u8;
            byte_idx += 1;
            acc >>= 8;
            bits_in_acc -= 8;
        }
    }
    if bits_in_acc > 0 {
        *out.get_mut(byte_idx).ok_or(EncodeError::BufferTooSmall)? = acc as u8;
    }
    Ok(())
}

/// `i`-th `t1` row decoded straight from `pk`, without touching the
/// other rows.
pub fn pk_t1_row(pk: &[u8], i: usize) -> Result<Poly<u32>, EncodeError> {
    let chunk = 32 * 10;
    let start = 32 + i * chunk;
    let slice = pk
        .get(start..start + chunk)
        .ok_or(EncodeError::BufferTooSmall)?;
    simple_bit_unpack(slice, 10)
}

/// `i`-th `z` row decoded straight from `sig`.
pub fn sig_z_row<const K: usize, const L: usize>(
    params: &Params<K, L>,
    sig: &[u8],
    i: usize,
) -> Result<Poly<u32>, EncodeError> {
    let z_bits = 1 + params.gamma1_bits;
    let z_chunk = 32 * z_bits;
    let off = params.ctilde_bytes + i * z_chunk;
    let slice = sig
        .get(off..off + z_chunk)
        .ok_or(EncodeError::BufferTooSmall)?;
    bit_unpack(slice, params.gamma1, z_bits)
}

/// `(b, bits)` for the `s1` / `s2` BitPack range (centered `[-eta, eta]`).
fn sk_s_packing<const K: usize, const L: usize>(params: &Params<K, L>) -> (u32, usize) {
    let eta = params.eta.value();
    (eta, bitlen(eta.saturating_mul(2)))
}

/// `(b, bits)` for the `t0` BitPack range. `D` is a compile-time
/// constant, so these fold and can't overflow at runtime.
fn sk_t0_packing() -> (u32, usize) {
    let t0_b = 1u32 << (D - 1);
    let t0_a = t0_b - 1;
    (t0_b, bitlen(t0_a + t0_b))
}

/// Decode `s1` / `s2` / `t0` from `sk` straight into the caller's NTT
/// slots, in canonical (pre-NTT) form. Bypasses the whole-sk
/// `DecodedSk` tuple to avoid staging a second copy of the secrets on
/// the stack. The `lowmem` sign path re-derives rows on demand via
/// [`SkSecretReader`] instead.
#[cfg(not(feature = "lowmem"))]
pub(crate) fn decode_sk_secrets<const K: usize, const L: usize>(
    params: &Params<K, L>,
    sk: &[u8],
    s1: &mut PolyVec<u32, L>,
    s2: &mut PolyVec<u32, K>,
    t0: &mut PolyVec<u32, K>,
) -> Result<(), EncodeError> {
    let (eta, eta_bits) = sk_s_packing(params);
    let s_chunk = eta_bits.saturating_mul(32);
    let (t0_b, t0_bits) = sk_t0_packing();
    let t0_chunk = t0_bits.saturating_mul(32);

    // Skip the rho / K / tr header; the caller lifts those out itself.
    let mut cur = sk.get(128..).ok_or(EncodeError::BufferTooSmall)?;
    for poly in s1.v.iter_mut() {
        let (row, rest) = cur
            .split_at_checked(s_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        *poly = bit_unpack(row, eta, eta_bits)?;
        cur = rest;
    }
    for poly in s2.v.iter_mut() {
        let (row, rest) = cur
            .split_at_checked(s_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        *poly = bit_unpack(row, eta, eta_bits)?;
        cur = rest;
    }
    for poly in t0.v.iter_mut() {
        let (row, rest) = cur
            .split_at_checked(t0_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        *poly = bit_unpack(row, t0_b, t0_bits)?;
        cur = rest;
    }
    Ok(())
}

/// Random-access view over the `s1` / `s2` / `t0` rows of an `sk`, for
/// the `lowmem` sign path which re-derives one secret row at a time
/// inside the kappa loop instead of holding the `s1_hat` / `s2_hat` /
/// `t0_hat` PolyVecs. The three regions are carved once with
/// `split_at_checked` and each row with [`sk_row`], so a malformed key or
/// out-of-range row yields `BufferTooSmall` rather than panicking. Holds
/// only borrows of `sk`, so the reader itself costs no secret stack.
#[cfg(feature = "lowmem")]
pub(crate) struct SkSecretReader<'a> {
    s1: &'a [u8],
    s2: &'a [u8],
    t0: &'a [u8],
    eta: u32,
    eta_bits: usize,
    s_chunk: usize,
    t0_b: u32,
    t0_bits: usize,
    t0_chunk: usize,
}

/// Row `i` of `chunk`-byte rows in `bytes`. Checked arithmetic and `get`
/// rather than `chunks_exact`, whose zero-size assert stays reachable when
/// the nonzero check lives in another function.
#[cfg(feature = "lowmem")]
fn sk_row(bytes: &[u8], chunk: usize, i: usize) -> Result<&[u8], EncodeError> {
    let start = i.checked_mul(chunk).ok_or(EncodeError::BufferTooSmall)?;
    let end = start
        .checked_add(chunk)
        .ok_or(EncodeError::BufferTooSmall)?;
    bytes.get(start..end).ok_or(EncodeError::BufferTooSmall)
}

#[cfg(feature = "lowmem")]
impl<'a> SkSecretReader<'a> {
    pub(crate) fn new<const K: usize, const L: usize>(
        params: &Params<K, L>,
        sk: &'a [u8],
    ) -> Result<Self, EncodeError> {
        let (eta, eta_bits) = sk_s_packing(params);
        let s_chunk = eta_bits.saturating_mul(32);
        let (t0_b, t0_bits) = sk_t0_packing();
        let t0_chunk = t0_bits.saturating_mul(32);
        let body = sk.get(128..).ok_or(EncodeError::BufferTooSmall)?;
        let (s1, rest) = body
            .split_at_checked(s_chunk.saturating_mul(L))
            .ok_or(EncodeError::BufferTooSmall)?;
        let (s2, rest) = rest
            .split_at_checked(s_chunk.saturating_mul(K))
            .ok_or(EncodeError::BufferTooSmall)?;
        // Carve t0 to exactly K rows so a truncated key fails here.
        let (t0, _) = rest
            .split_at_checked(t0_chunk.saturating_mul(K))
            .ok_or(EncodeError::BufferTooSmall)?;
        Ok(Self {
            s1,
            s2,
            t0,
            eta,
            eta_bits,
            s_chunk,
            t0_b,
            t0_bits,
            t0_chunk,
        })
    }

    pub(crate) fn s1_row(&self, i: usize) -> Result<Poly<u32>, EncodeError> {
        let row = sk_row(self.s1, self.s_chunk, i)?;
        bit_unpack(row, self.eta, self.eta_bits)
    }

    pub(crate) fn s2_row(&self, i: usize) -> Result<Poly<u32>, EncodeError> {
        let row = sk_row(self.s2, self.s_chunk, i)?;
        bit_unpack(row, self.eta, self.eta_bits)
    }

    pub(crate) fn t0_row(&self, i: usize) -> Result<Poly<u32>, EncodeError> {
        let row = sk_row(self.t0, self.t0_chunk, i)?;
        bit_unpack(row, self.t0_b, self.t0_bits)
    }
}

/// A signature's hint, accepted by FIPS 204 `HintBitUnpack` (Alg 21).
/// Holds the `omega` position bytes and the `K` cumulative row ends;
/// [`HintRows::rows`] splits the positions by those ends, which
/// [`HintRows::parse`] has already checked, so no count read from the
/// signature can make a split fail.
pub(crate) struct HintRows<'a, const K: usize> {
    positions: &'a [u8],
    ends: &'a [u8; K],
}

impl<'a, const K: usize> HintRows<'a, K> {
    /// `hint` is the `omega + K`-byte hint encoding: `omega` position bytes,
    /// then each row's cumulative end index. `None` for any encoding
    /// `HintBitUnpack` rejects: a decreasing or over-`omega` end index,
    /// positions within a row that are not strictly increasing, or a
    /// nonzero unused position byte.
    pub(crate) fn parse(hint: &'a [u8], omega: usize) -> Option<Self> {
        let (positions, ends) = hint.split_at_checked(omega)?;
        let ends: &[u8; K] = ends.try_into().ok()?;
        let mut rest = positions;
        let mut start = 0usize;
        for &end in ends {
            // Splitting off `end - start` bytes rejects an end past `omega`.
            let (row, tail) = rest.split_at_checked(usize::from(end).checked_sub(start)?)?;
            let mut prev: Option<u8> = None;
            for &pos in row {
                if prev.is_some_and(|p| pos <= p) {
                    return None;
                }
                prev = Some(pos);
            }
            rest = tail;
            start = usize::from(end);
        }
        rest.iter()
            .all(|&b| b == 0)
            .then_some(Self { positions, ends })
    }

    /// The `K` rows of strictly increasing set positions, in order. A `u8`
    /// position is always below `N` = 256.
    pub(crate) fn rows(&self) -> impl Iterator<Item = &'a [u8]> + use<'a, K> {
        let mut rest = self.positions;
        let mut start = 0usize;
        self.ends.iter().map(move |&end| {
            // `parse` checked every split, so the empty fallback is never taken.
            let (row, tail) = rest
                .split_at_checked(usize::from(end).saturating_sub(start))
                .unwrap_or((&[], &[]));
            rest = tail;
            start = usize::from(end);
            row
        })
    }
}

/// The hint of `sig`, parsed with [`HintRows::parse`]. `None` when `sig`
/// is too short or the hint is malformed.
pub(crate) fn sig_hint<'a, const K: usize, const L: usize>(
    params: &Params<K, L>,
    sig: &'a [u8],
) -> Option<HintRows<'a, K>> {
    let z_chunk = 32 * (1 + params.gamma1_bits);
    let off = params.ctilde_bytes + L * z_chunk;
    HintRows::parse(sig.get(off..)?, params.omega)
}

/// Round-trip test helper; the sign path decodes rows individually.
#[cfg(test)]
pub type DecodedSk<const K: usize, const L: usize> = (
    [u8; 32],
    [u8; 32],
    [u8; 64],
    PolyVec<u32, L>,
    PolyVec<u32, K>,
    PolyVec<u32, K>,
);

/// pkEncode (FIPS 204 Alg 22). Output length: `32 + 32 * K * 10`.
pub fn pk_encode<const K: usize>(
    rho: &[u8; 32],
    t1: &PolyVec<u32, K>,
    out: &mut [u8],
) -> Result<(), EncodeError> {
    out.get_mut(..32)
        .ok_or(EncodeError::BufferTooSmall)?
        .copy_from_slice(rho);
    let c_bits = 10;
    let chunk = 32 * c_bits;
    for i in 0..K {
        let start = 32 + i * chunk;
        let dst = out
            .get_mut(start..start + chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        simple_bit_pack(&t1.v[i], c_bits, dst)?;
    }
    Ok(())
}

/// skEncode (FIPS 204 Alg 24). Output length: `params.sk_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn sk_encode<const K: usize, const L: usize>(
    params: &Params<K, L>,
    rho: &[u8; 32],
    big_k: &[u8; 32],
    tr: &[u8; 64],
    s1: &PolyVec<u32, L>,
    s2: &PolyVec<u32, K>,
    t0: &PolyVec<u32, K>,
    out: &mut [u8],
) -> Result<(), EncodeError> {
    out.get_mut(..32)
        .ok_or(EncodeError::BufferTooSmall)?
        .copy_from_slice(rho);
    out.get_mut(32..64)
        .ok_or(EncodeError::BufferTooSmall)?
        .copy_from_slice(big_k);
    out.get_mut(64..128)
        .ok_or(EncodeError::BufferTooSmall)?
        .copy_from_slice(tr);

    let eta = params.eta.value();
    let eta_bits = bitlen(2 * eta);
    let s_chunk = 32 * eta_bits;
    let mut off = 128;
    for i in 0..L {
        let dst = out
            .get_mut(off..off + s_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        bit_pack(&s1.v[i], eta, eta_bits, dst)?;
        off += s_chunk;
    }
    for i in 0..K {
        let dst = out
            .get_mut(off..off + s_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        bit_pack(&s2.v[i], eta, eta_bits, dst)?;
        off += s_chunk;
    }
    let t0_a = (1u32 << (D - 1)) - 1;
    let t0_b = 1u32 << (D - 1);
    let t0_bits = bitlen(t0_a + t0_b);
    let t0_chunk = 32 * t0_bits;
    for i in 0..K {
        let dst = out
            .get_mut(off..off + t0_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        bit_pack(&t0.v[i], t0_b, t0_bits, dst)?;
        off += t0_chunk;
    }
    Ok(())
}

/// skDecode (FIPS 204 Alg 25). Inverse of [`sk_encode`]; the sign path
/// streams rows via the `sk_*_row` accessors, so this whole-sk form is
/// kept for the encode/decode round-trip tests.
#[cfg(test)]
pub fn sk_decode<const K: usize, const L: usize>(
    params: &Params<K, L>,
    sk: &[u8],
) -> Result<DecodedSk<K, L>, EncodeError> {
    if sk.len() != params.sk_bytes {
        return Err(EncodeError::BufferTooSmall);
    }
    let mut rho = [0u8; 32];
    let mut big_k = [0u8; 32];
    let mut tr = [0u8; 64];
    rho.copy_from_slice(&sk[..32]);
    big_k.copy_from_slice(&sk[32..64]);
    tr.copy_from_slice(&sk[64..128]);

    let eta = params.eta.value();
    let eta_bits = bitlen(2 * eta);
    let s_chunk = 32 * eta_bits;
    let mut off = 128;
    let mut s1 = PolyVec::<u32, L>::zero();
    let mut s2 = PolyVec::<u32, K>::zero();
    for i in 0..L {
        let src = sk
            .get(off..off + s_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        s1.v[i] = bit_unpack(src, eta, eta_bits)?;
        off += s_chunk;
    }
    for i in 0..K {
        let src = sk
            .get(off..off + s_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        s2.v[i] = bit_unpack(src, eta, eta_bits)?;
        off += s_chunk;
    }
    let t0_a = (1u32 << (D - 1)) - 1;
    let t0_b = 1u32 << (D - 1);
    let t0_bits = bitlen(t0_a + t0_b);
    let t0_chunk = 32 * t0_bits;
    let mut t0 = PolyVec::<u32, K>::zero();
    for i in 0..K {
        let src = sk
            .get(off..off + t0_chunk)
            .ok_or(EncodeError::BufferTooSmall)?;
        t0.v[i] = bit_unpack(src, t0_b, t0_bits)?;
        off += t0_chunk;
    }
    Ok((rho, big_k, tr, s1, s2, t0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87, from_signed};
    const ETA: crate::params::Eta = ML_DSA_44.eta;
    const GAMMA1: u32 = ML_DSA_44.gamma1;
    const GAMMA1_BITS: usize = ML_DSA_44.gamma1_bits;
    const W1_BITS: usize = ML_DSA_44.w1_bits;

    #[test]
    fn bitlen_basic() {
        assert_eq!(bitlen(0), 0);
        assert_eq!(bitlen(1), 1);
        assert_eq!(bitlen(2), 2);
        assert_eq!(bitlen(3), 2);
        assert_eq!(bitlen(255), 8);
        assert_eq!(bitlen(256), 9);
    }

    #[test]
    fn simple_bit_pack_unpack_roundtrip() {
        let mut p = Poly::<u32>::zero();
        let max = (1u32 << W1_BITS) - 1;
        for j in 0..N {
            p.coeffs[j] = (j as u32) & max;
        }
        let mut buf = [0u8; 32 * W1_BITS];
        simple_bit_pack(&p, W1_BITS, &mut buf).unwrap();
        let q = simple_bit_unpack(&buf, W1_BITS).unwrap();
        assert_eq!(q, p);
    }

    #[test]
    fn bit_pack_unpack_eta() {
        let eta = ETA.value();
        let c_bits = bitlen(2 * eta);
        let mut p = Poly::<u32>::zero();
        for j in 0..N {
            let s = (j as i32 % (2 * eta as i32 + 1)) - eta as i32;
            p.coeffs[j] = from_signed(s, Q);
        }
        let mut buf = vec![0u8; 32 * c_bits];
        bit_pack(&p, eta, c_bits, &mut buf).unwrap();
        let q = bit_unpack(&buf, eta, c_bits).unwrap();
        assert_eq!(q, p);
    }

    #[test]
    fn bit_pack_unpack_gamma1() {
        let a = GAMMA1 - 1;
        let b = GAMMA1;
        let c_bits = 1 + GAMMA1_BITS;
        let mut p = Poly::<u32>::zero();
        let span = a + b + 1;
        let mut state: u64 = 0xa5a5a5a5a5a5a5a5;
        for j in 0..N {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let r = (state as u32) % span;
            let s = r as i32 - a as i32;
            p.coeffs[j] = from_signed(s, Q);
        }
        let mut buf = vec![0u8; 32 * c_bits];
        bit_pack(&p, b, c_bits, &mut buf).unwrap();
        let q = bit_unpack(&buf, b, c_bits).unwrap();
        assert_eq!(q, p);
    }

    fn pk_t1_row_roundtrip<const KK: usize, const LL: usize>(p: &Params<KK, LL>) {
        let rho = [7u8; 32];
        let mut t1 = PolyVec::<u32, KK>::zero();
        for i in 0..KK {
            for j in 0..N {
                t1.v[i].coeffs[j] = (i as u32 * 31 + j as u32) & 0x3FF;
            }
        }
        let mut pk = vec![0u8; p.pk_bytes];
        pk_encode(&rho, &t1, &mut pk).unwrap();
        assert_eq!(&pk[..32], &rho);
        for i in 0..KK {
            assert_eq!(pk_t1_row(&pk, i).unwrap(), t1.v[i]);
        }
    }

    fn sk_roundtrip<const KK: usize, const LL: usize>(p: &Params<KK, LL>) {
        let rho = [1u8; 32];
        let big_k = [2u8; 32];
        let tr = [3u8; 64];
        let mut s1 = PolyVec::<u32, LL>::zero();
        let mut s2 = PolyVec::<u32, KK>::zero();
        let mut t0 = PolyVec::<u32, KK>::zero();
        let eta = p.eta.value() as i32;
        for i in 0..LL {
            for j in 0..N {
                let s = ((i + j) as i32 % (2 * eta + 1)) - eta;
                s1.v[i].coeffs[j] = from_signed(s, Q);
            }
        }
        for i in 0..KK {
            for j in 0..N {
                let s = ((i + j + 5) as i32 % (2 * eta + 1)) - eta;
                s2.v[i].coeffs[j] = from_signed(s, Q);
                let t = (((j as i32) % (1 << D)) - (1 << (D - 1))) + 1;
                let t = t.clamp(-(1 << (D - 1)) + 1, 1 << (D - 1));
                t0.v[i].coeffs[j] = from_signed(t, Q);
            }
        }
        let mut sk = vec![0u8; p.sk_bytes];
        sk_encode(p, &rho, &big_k, &tr, &s1, &s2, &t0, &mut sk).unwrap();
        let (rho2, k2, tr2, s1_2, s2_2, t0_2) = sk_decode(p, &sk).unwrap();
        assert_eq!(rho2, rho);
        assert_eq!(k2, big_k);
        assert_eq!(tr2, tr);
        assert_eq!(s1_2, s1);
        assert_eq!(s2_2, s2);
        assert_eq!(t0_2, t0);
    }

    #[test]
    fn pk_roundtrip_44() {
        pk_t1_row_roundtrip(&ML_DSA_44);
    }
    #[test]
    fn pk_roundtrip_65() {
        pk_t1_row_roundtrip(&ML_DSA_65);
    }
    #[test]
    fn pk_roundtrip_87() {
        pk_t1_row_roundtrip(&ML_DSA_87);
    }

    #[test]
    fn sk_roundtrip_44() {
        sk_roundtrip(&ML_DSA_44);
    }
    #[test]
    fn sk_roundtrip_65() {
        sk_roundtrip(&ML_DSA_65);
    }
    #[test]
    fn sk_roundtrip_87() {
        sk_roundtrip(&ML_DSA_87);
    }

    #[cfg(feature = "lowmem")]
    #[test]
    fn sk_row_bounds() {
        let bytes: [u8; 10] = core::array::from_fn(|i| i as u8);
        assert_eq!(sk_row(&bytes, 3, 0), Ok(&bytes[0..3]));
        assert_eq!(sk_row(&bytes, 3, 2), Ok(&bytes[6..9]));
        // Row 3 would end at byte 12; the slice has 10.
        assert_eq!(sk_row(&bytes, 3, 3), Err(EncodeError::BufferTooSmall));
        assert_eq!(
            sk_row(&bytes, 3, usize::MAX),
            Err(EncodeError::BufferTooSmall)
        );
        assert_eq!(
            sk_row(&bytes, usize::MAX, 1),
            Err(EncodeError::BufferTooSmall)
        );
        assert_eq!(
            sk_row(&bytes, usize::MAX, 0),
            Err(EncodeError::BufferTooSmall)
        );
    }

    /// A truncated sk fails when the reader is built, and a row past the
    /// last one fails on access.
    #[cfg(feature = "lowmem")]
    #[test]
    fn sk_secret_reader_rejects_short_key_and_bad_row() {
        let sk = [0u8; ML_DSA_44.sk_bytes];
        assert!(SkSecretReader::new(&ML_DSA_44, &sk[..sk.len() - 1]).is_err());
        let reader = SkSecretReader::new(&ML_DSA_44, &sk).unwrap();
        assert!(reader.s1_row(3).is_ok());
        assert!(reader.s1_row(4).is_err());
        assert!(reader.s2_row(3).is_ok());
        assert!(reader.s2_row(4).is_err());
        assert!(reader.t0_row(3).is_ok());
        assert!(reader.t0_row(4).is_err());
    }

    /// omega = 4, K = 2: row 0 = {3, 9}, row 1 = {1}, one unused byte.
    const HINT_OK: [u8; 6] = [3, 9, 1, 0, 2, 3];

    #[test]
    fn hint_rows_splits_valid_hint() {
        let rows = |h: &[u8]| -> Vec<Vec<u8>> {
            HintRows::<2>::parse(h, 4)
                .unwrap()
                .rows()
                .map(<[u8]>::to_vec)
                .collect()
        };
        assert_eq!(rows(&HINT_OK), [vec![3, 9], vec![1]]);
        assert_eq!(rows(&[0, 0, 0, 0, 0, 0]), [vec![], vec![]]);
        assert_eq!(rows(&[0, 255, 7, 8, 2, 4]), [vec![0, 255], vec![7, 8]]);
    }

    #[test]
    fn hint_rows_rejects_malformed() {
        let reject = |h: &[u8]| HintRows::<2>::parse(h, 4).is_none();
        // Length other than omega + K.
        assert!(reject(&HINT_OK[..5]));
        assert!(reject(&[3, 9, 1, 0, 2, 3, 0]));
        assert!(reject(&[]));
        // Decreasing end index.
        assert!(reject(&[3, 9, 1, 0, 2, 1]));
        // End index past omega.
        assert!(reject(&[3, 9, 1, 0, 2, 5]));
        assert!(reject(&[3, 9, 1, 0, 5, 5]));
        // Positions within a row not strictly increasing.
        assert!(reject(&[9, 3, 1, 0, 2, 3]));
        assert!(reject(&[3, 3, 1, 0, 2, 3]));
        // End index past omega in a row other than the last.
        assert!(reject(&[3, 9, 1, 0, 5, 3]));
        // Nonzero unused position byte.
        assert!(reject(&[3, 9, 1, 7, 2, 3]));
    }

    /// Positions restart at each row: row 1 may start below row 0's last.
    #[test]
    fn hint_rows_orders_within_row_only() {
        let h = HintRows::<2>::parse(&[200, 201, 5, 0, 2, 3], 4).unwrap();
        let rows: Vec<&[u8]> = h.rows().collect();
        assert_eq!(rows, [&[200u8, 201][..], &[5u8][..]]);
    }

    /// An empty row between two non-empty ones (end == start mid-way).
    #[test]
    fn hint_rows_empty_middle_row() {
        let h = HintRows::<3>::parse(&[4, 6, 0, 1, 1, 2], 3).unwrap();
        let rows: Vec<&[u8]> = h.rows().collect();
        assert_eq!(rows, [&[4u8][..], &[][..], &[6u8][..]]);
    }

    /// `sig_hint` takes the hint as the tail of `sig`, so a signature one
    /// byte short or long leaves the wrong number of end indices.
    #[test]
    fn sig_hint_rejects_wrong_sig_length() {
        use crate::params::ML_DSA_44;
        let sig = vec![0u8; ML_DSA_44.sig_bytes];
        assert!(sig_hint(&ML_DSA_44, &sig).is_some());
        assert!(sig_hint(&ML_DSA_44, &sig[..sig.len() - 1]).is_none());
        let mut long = sig.clone();
        long.push(0);
        assert!(sig_hint(&ML_DSA_44, &long).is_none());
        assert!(sig_hint(&ML_DSA_44, &[]).is_none());
    }
}
