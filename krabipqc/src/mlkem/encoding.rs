//! ML-KEM encoding helpers (FIPS 203 §4.2):
//!
//! * `Compress_d` / `Decompress_d` (Alg 4/5) — d-bit rounding.
//! * `ByteEncode_d` / `ByteDecode_d` (Alg 5/6) — pack 256 d-bit ints.
//!
//! The byte codecs take an encoded polynomial as a [`PolyBytes<D>`]: eight
//! `D`-bit coefficients fill exactly `D` bytes, so the type fixes the
//! length and the codecs cannot fail. The packing itself is one
//! width-agnostic function per direction; a per-width instance would
//! repeat the same loop for every `D` without removing any of its work.
//! Compression keeps a runtime `d` for the same reason: its divisor is
//! `2q` at every width.

use crate::encoding::EncodeError;
use crate::mlkem::params::{N, Q};
use crate::poly::Poly;
use crate::polyvec::PolyVec;

const Q_VAL: u32 = Q;

/// One polynomial packed at `D` bits per coefficient: 32 groups of eight
/// coefficients, `D` bytes each.
pub(crate) type PolyBytes<const D: usize> = [[u8; D]; 32];

/// The first `LEN` whole [`PolyBytes<D>`] of `bytes`, or `None` if it is
/// shorter than that.
pub(crate) fn poly_rows<const D: usize, const LEN: usize>(
    bytes: &[u8],
) -> Option<&[PolyBytes<D>; LEN]> {
    bytes
        .as_chunks::<D>()
        .0
        .as_chunks::<32>()
        .0
        .first_chunk::<LEN>()
}

/// Mutable [`poly_rows`].
pub(crate) fn poly_rows_mut<const D: usize, const LEN: usize>(
    bytes: &mut [u8],
) -> Option<&mut [PolyBytes<D>; LEN]> {
    bytes
        .as_chunks_mut::<D>()
        .0
        .as_chunks_mut::<32>()
        .0
        .first_chunk_mut::<LEN>()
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
#[inline(always)]
pub(crate) fn byte_encode<const D: usize>(p: &Poly<u32>, out: &mut PolyBytes<D>) {
    const { assert!(D >= 1 && D <= 12) };
    pack_bits(p, D as u32, out.as_flattened_mut());
}

/// ByteDecode_d (Alg 6): inverse of [`byte_encode`].
#[inline(always)]
pub(crate) fn byte_decode<const D: usize>(bytes: &PolyBytes<D>) -> Poly<u32> {
    const { assert!(D >= 1 && D <= 12) };
    unpack_bits(bytes.as_flattened(), D as u32)
}

/// [`byte_encode`] at `D = 1`, writing the 32-byte message directly.
#[inline(always)]
pub(crate) fn byte_encode_msg(p: &Poly<u32>, out: &mut [u8; 32]) {
    pack_bits(p, 1, out);
}

/// [`byte_decode`] at `D = 1`, reading the 32-byte message directly.
#[inline(always)]
pub(crate) fn byte_decode_msg(bytes: &[u8; 32]) -> Poly<u32> {
    unpack_bits(bytes, 1)
}

/// Packs `p` at `d` bits per coefficient into `out`, which the wrappers
/// size to exactly `32 * d` bytes. At most 19 bits are pending at once
/// (7 carried plus 12 new), so a `u32` accumulator suffices. Kept out of
/// line so every width shares one copy; inlined, each call site gets its
/// own loop.
#[inline(never)]
fn pack_bits(p: &Poly<u32>, d: u32, out: &mut [u8]) {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    // `out` holds exactly the bytes the coefficients emit, so `next`
    // never runs dry; the `if let` keeps that fact out of the panic path.
    let mut bytes = out.iter_mut();
    for &c in &p.coeffs {
        acc |= c << bits;
        bits += d;
        while bits >= 8 {
            if let Some(b) = bytes.next() {
                *b = acc as u8;
            }
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// Inverse of [`pack_bits`]. At most 11 bits are pending when a byte is
/// added, so 19 bits again bound the accumulator. Out of line for the
/// same reason as [`pack_bits`].
#[inline(never)]
fn unpack_bits(bytes: &[u8], d: u32) -> Poly<u32> {
    let mut out = Poly::<u32>::zero();
    let mask = (1u32 << d) - 1;
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    // See `pack_bits`: `bytes` holds exactly what the coefficients consume.
    let mut src = bytes.iter();
    for c in out.coeffs.iter_mut() {
        while bits < d {
            if let Some(&b) = src.next() {
                acc |= (b as u32) << bits;
            }
            bits += 8;
        }
        *c = acc & mask;
        acc >>= d;
        bits -= d;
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
    let rows = poly_rows::<12, K>(ek_pke).ok_or(EncodeError::BufferTooSmall)?;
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

/// ByteEncode for a PolyVec: pack each polynomial with `D` bits per coeff.
pub(crate) fn byte_encode_vec<const D: usize, const LEN: usize>(
    v: &PolyVec<u32, LEN>,
    out: &mut [PolyBytes<D>; LEN],
) {
    for (p, slot) in v.v.iter().zip(out) {
        byte_encode(p, slot);
    }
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
        // Pre-filled so a byte the encoder ORs into instead of
        // overwriting shows up as a mismatch.
        let mut buf: PolyBytes<D> = [[0xFF; D]; 32];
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
        matches_reference::<2>();
        matches_reference::<3>();
        matches_reference::<4>();
        matches_reference::<5>();
        matches_reference::<6>();
        matches_reference::<7>();
        matches_reference::<8>();
        matches_reference::<9>();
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
    fn message_codec_matches_width_1() {
        let m: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x5B) ^ 0xA6);
        let p = byte_decode_msg(&m);
        assert_eq!(p, byte_decode::<1>(&m.map(|b| [b])));
        let mut out = [0xFFu8; 32];
        byte_encode_msg(&p, &mut out);
        assert_eq!(out, m);
    }

    #[test]
    fn poly_rows_needs_every_row() {
        let buf = vec![0u8; 32 * 12 * 2 - 1];
        assert!(poly_rows::<12, 2>(&buf).is_none());
        assert!(poly_rows::<12, 1>(&buf).is_some());
        let buf = vec![0u8; 32 * 12 * 2 + 5];
        assert!(poly_rows::<12, 2>(&buf).is_some());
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
