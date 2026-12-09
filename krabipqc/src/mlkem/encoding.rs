//! ML-KEM encoding helpers (FIPS 203 §4.2):
//!
//! * `Compress_d` / `Decompress_d` (Alg 4/5) — d-bit rounding.
//! * `ByteEncode_d` / `ByteDecode_d` (Alg 5/6) — pack 256 d-bit ints.
//!
//! The byte codecs take their bit width as a const generic `D`. Eight
//! `D`-bit coefficients fill exactly `D` bytes, so an encoded polynomial is
//! a [`PolyBytes<D>`] and the codecs index both sides by type, with no
//! length to check. Compression keeps a runtime `d`: its divisor is `2q`
//! at every width, so a constant `d` saves nothing and only multiplies the
//! instances.

use crate::encoding::EncodeError;
use crate::mlkem::params::{N, Q};
use crate::poly::Poly;
use crate::polyvec::PolyVec;

const Q_VAL: u32 = Q;

/// One polynomial packed at `D` bits per coefficient: 32 groups of eight
/// coefficients, `D` bytes each.
pub(crate) type PolyBytes<const D: usize> = [[u8; D]; 32];

/// The whole [`PolyBytes<D>`] at the front of `bytes`, in order; a
/// trailing partial polynomial is left out.
pub(crate) fn polys<const D: usize>(bytes: &[u8]) -> &[PolyBytes<D>] {
    bytes.as_chunks::<D>().0.as_chunks::<32>().0
}

/// Mutable [`polys`].
pub(crate) fn polys_mut<const D: usize>(bytes: &mut [u8]) -> &mut [PolyBytes<D>] {
    bytes.as_chunks_mut::<D>().0.as_chunks_mut::<32>().0
}

/// Compress_d (Alg 4): map x ∈ Z_q to a d-bit integer via
/// `round((2^d / q) * x)`. u32 so the const-divisor lowers to
/// UMULL+shift on no-UDIV cores (cortex-m3). `d` must be in 1..=11.
#[inline]
pub(crate) fn compress_d(x: u32, d: usize) -> u32 {
    let num = (x << d).wrapping_mul(2) + Q_VAL;
    let y = num / (2 * Q_VAL);
    y & ((1u32 << d) - 1)
}

/// Decompress_d (Alg 5): map a d-bit integer y to Z_q via
/// `round((q / 2^d) * y)`. `d` must be in 1..=11.
#[inline]
pub(crate) fn decompress_d(y: u32, d: usize) -> u32 {
    (y * Q_VAL + (1u32 << (d - 1))) >> d
}

/// Apply [`compress_d`] coefficient-wise.
pub(crate) fn compress_poly(p: &Poly<u32>, d: usize) -> Poly<u32> {
    let mut out = Poly::<u32>::zero();
    for i in 0..N {
        out.coeffs[i] = compress_d(p.coeffs[i], d);
    }
    out
}

/// Apply [`decompress_d`] coefficient-wise.
pub(crate) fn decompress_poly(p: &Poly<u32>, d: usize) -> Poly<u32> {
    let mut out = Poly::<u32>::zero();
    for i in 0..N {
        out.coeffs[i] = decompress_d(p.coeffs[i], d);
    }
    out
}

/// ByteEncode_d (Alg 5): pack 256 coefficients, each occupying `D` bits,
/// LSB-first within each byte.
pub(crate) fn byte_encode<const D: usize>(p: &Poly<u32>, out: &mut PolyBytes<D>) {
    const { assert!(D >= 1 && D <= 12) };
    for (group, dst) in p.coeffs.as_chunks::<8>().0.iter().zip(out.iter_mut()) {
        let mut acc: u64 = 0;
        let mut bits: u32 = 0;
        // Eight coefficients emit exactly `D` bytes, so `next` never runs
        // dry; the `if let` keeps that fact out of the panic path.
        let mut bytes = dst.iter_mut();
        for &c in group {
            acc |= (c as u64) << bits;
            bits += D as u32;
            while bits >= 8 {
                if let Some(b) = bytes.next() {
                    *b = acc as u8;
                }
                acc >>= 8;
                bits -= 8;
            }
        }
    }
}

/// ByteDecode_d (Alg 6): inverse of [`byte_encode`].
pub(crate) fn byte_decode<const D: usize>(bytes: &PolyBytes<D>) -> Poly<u32> {
    const { assert!(D >= 1 && D <= 12) };
    let mut out = Poly::<u32>::zero();
    let mask = (1u32 << D) - 1;
    for (src, group) in bytes
        .iter()
        .zip(out.coeffs.as_chunks_mut::<8>().0.iter_mut())
    {
        let mut acc: u64 = 0;
        let mut bits: u32 = 0;
        // Eight coefficients consume exactly `D` bytes; see `byte_encode`.
        let mut src = src.iter();
        for c in group.iter_mut() {
            while bits < D as u32 {
                if let Some(&b) = src.next() {
                    acc |= (b as u64) << bits;
                }
                bits += 8;
            }
            *c = (acc as u32) & mask;
            acc >>= D;
            bits -= D as u32;
        }
    }
    out
}

/// FIPS 203 §7.2 encapsulation-key modulus check. For each of the `K`
/// 384-byte chunks of `ek_pke`, decode the 12-bit packed coefficients
/// and reject if any value is ≥ q (i.e. the encoding is non-canonical).
///
/// Equivalent to `ByteEncode_12(ByteDecode_12(ek_pke)) == ek_pke`,
/// since our `byte_decode` does not reduce mod q.
pub(crate) fn ek_modulus_check<const K: usize>(ek_pke: &[u8]) -> Result<(), EncodeError> {
    let rows = polys::<12>(ek_pke)
        .get(..K)
        .ok_or(EncodeError::BufferTooSmall)?;
    for row in rows {
        let p = byte_decode(row);
        for &c in &p.coeffs {
            if c >= Q {
                return Err(EncodeError::NotCanonical);
            }
        }
    }
    Ok(())
}

/// ByteEncode for a PolyVec: pack each polynomial with `D` bits per coeff
/// into the front of `out`.
pub(crate) fn byte_encode_vec<const D: usize, const LEN: usize>(
    v: &PolyVec<u32, LEN>,
    out: &mut [u8],
) -> Result<(), EncodeError> {
    let slots = polys_mut::<D>(out)
        .get_mut(..LEN)
        .ok_or(EncodeError::BufferTooSmall)?;
    for (p, slot) in v.v.iter().zip(slots) {
        byte_encode(p, slot);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::to_signed;
    use crate::sb::sb_sub;

    #[test]
    fn compress_decompress_d_bounds() {
        // For random x, decompress(compress(x)) is within q / 2^(d+1) of x.
        let mut state: u64 = 0xdead_cafe_beef_1234;
        for _ in 0..2000 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let x = (state as u32) % Q_VAL;
            for &d in &[1usize, 4, 5, 10, 11] {
                let y = compress_d(x, d);
                assert!(
                    y < (1u32 << d),
                    "compress_{}({}) = {} out of range",
                    d,
                    x,
                    y
                );
                let xr = decompress_d(y, d);
                // |xr - x| ≤ ceil(q / 2^(d+1))
                let bound = (Q_VAL + (1u32 << (d + 1)) - 1) >> (d + 1);
                let centered = to_signed(sb_sub(xr, x, Q), Q).unsigned_abs();
                assert!(
                    centered <= bound,
                    "d={}, x={}, y={}, xr={}, centered diff={} > bound={}",
                    d,
                    x,
                    y,
                    xr,
                    centered,
                    bound
                );
            }
        }
    }

    #[test]
    fn byte_encode_decode_roundtrip_d12() {
        let mut p = Poly::<u32>::zero();
        for i in 0..N {
            p.coeffs[i] = (i as u32 * 13 + 7) % Q_VAL;
        }
        let mut buf: PolyBytes<12> = [[0; 12]; 32];
        byte_encode(&p, &mut buf);
        assert_eq!(byte_decode(&buf), p);
    }

    fn roundtrip_all_widths<const D: usize>() {
        let mut p = Poly::<u32>::zero();
        let mask = (1u32 << D) - 1;
        for i in 0..N {
            p.coeffs[i] = (i as u32).wrapping_mul(0x9E37_79B9) >> 7 & mask;
        }
        let mut buf: PolyBytes<D> = [[0; D]; 32];
        byte_encode(&p, &mut buf);
        assert_eq!(byte_decode(&buf), p, "D={D}");
    }

    #[test]
    fn byte_encode_decode_roundtrip_every_width() {
        roundtrip_all_widths::<1>();
        roundtrip_all_widths::<2>();
        roundtrip_all_widths::<3>();
        roundtrip_all_widths::<4>();
        roundtrip_all_widths::<5>();
        roundtrip_all_widths::<6>();
        roundtrip_all_widths::<7>();
        roundtrip_all_widths::<8>();
        roundtrip_all_widths::<9>();
        roundtrip_all_widths::<10>();
        roundtrip_all_widths::<11>();
        roundtrip_all_widths::<12>();
    }

    /// The reference bit-at-a-time packing from FIPS 203 Alg 5, against
    /// which the grouped encoder is checked byte for byte.
    fn reference_encode(p: &Poly<u32>, d: usize) -> Vec<u8> {
        let mut out = vec![0u8; 32 * d];
        for (i, &c) in p.coeffs.iter().enumerate() {
            for j in 0..d {
                let bit = (c >> j) & 1;
                let pos = i * d + j;
                out[pos / 8] |= (bit as u8) << (pos % 8);
            }
        }
        out
    }

    fn matches_reference<const D: usize>() {
        let mut p = Poly::<u32>::zero();
        let mask = (1u32 << D) - 1;
        for i in 0..N {
            p.coeffs[i] = (i as u32).wrapping_mul(0x85EB_CA6B) >> 5 & mask;
        }
        let mut buf: PolyBytes<D> = [[0; D]; 32];
        byte_encode(&p, &mut buf);
        assert_eq!(
            buf.as_flattened(),
            reference_encode(&p, D).as_slice(),
            "D={D}"
        );
    }

    #[test]
    fn byte_encode_matches_reference() {
        matches_reference::<1>();
        matches_reference::<4>();
        matches_reference::<5>();
        matches_reference::<10>();
        matches_reference::<11>();
        matches_reference::<12>();
    }

    fn compress_roundtrip<const D: usize>(p: &Poly<u32>) {
        let cp = compress_poly(p, D);
        let mut buf: PolyBytes<D> = [[0; D]; 32];
        byte_encode(&cp, &mut buf);
        let dp = byte_decode(&buf);
        assert_eq!(dp, cp, "byte enc/dec at d={D}");
        let recovered = decompress_poly(&dp, D);
        let bound = (Q_VAL + (1u32 << (D + 1)) - 1) >> (D + 1);
        for (a, b) in p.coeffs.iter().zip(recovered.coeffs.iter()) {
            let diff = to_signed(sb_sub(*b, *a, Q), Q).unsigned_abs();
            assert!(diff <= bound, "d={D}, diff={diff} > bound={bound}");
        }
    }

    #[test]
    fn compress_then_byte_encode_roundtrip() {
        let mut p = Poly::<u32>::zero();
        for i in 0..N {
            p.coeffs[i] = (i as u32 * 19 + 3) % Q_VAL;
        }
        compress_roundtrip::<1>(&p);
        compress_roundtrip::<4>(&p);
        compress_roundtrip::<5>(&p);
        compress_roundtrip::<10>(&p);
        compress_roundtrip::<11>(&p);
    }

    #[test]
    fn polys_drops_partial_tail() {
        let buf = vec![0u8; 32 * 12 * 2 - 1];
        assert_eq!(polys::<12>(&buf).len(), 1);
        let buf = vec![0u8; 32 * 12 * 2];
        assert_eq!(polys::<12>(&buf).len(), 2);
    }

    #[test]
    fn ek_modulus_check_short_errors() {
        let buf = vec![0u8; 384 * 2 - 1];
        assert_eq!(
            ek_modulus_check::<2>(&buf),
            Err(EncodeError::BufferTooSmall)
        );
    }
}
