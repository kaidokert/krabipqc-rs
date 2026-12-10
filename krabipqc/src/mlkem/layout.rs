//! Byte layouts of the FIPS 203 keys and ciphertext (§7.1–7.3), as typed
//! views over the per-set byte arrays.
//!
//! Every field is a byte array, so the structs have alignment 1 and no
//! padding. `zerocopy::transmute_ref!` / `transmute_mut!` cast a
//! `[u8; N]` to one of them and fail to compile unless the sizes match;
//! the parts are then field accesses that cannot fail.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::mlkem::encoding::PolyBytes;

/// `ek = ByteEncode_12(t̂) || ρ`.
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct EncapsKey<const K: usize> {
    pub(crate) t_hat: [PolyBytes<12>; K],
    pub(crate) rho: [u8; 32],
}

/// `dk = ByteEncode_12(ŝ) || ek || H(ek) || z`.
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct DecapsKey<const K: usize> {
    pub(crate) s_hat: [PolyBytes<12>; K],
    pub(crate) ek: EncapsKey<K>,
    pub(crate) h_ek: [u8; 32],
    pub(crate) z: [u8; 32],
}

/// `c = ByteEncode_du(Compress_du(u)) || ByteEncode_dv(Compress_dv(v))`.
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct Ciphertext<const K: usize, const DU: usize, const DV: usize> {
    pub(crate) u: [PolyBytes<DU>; K],
    pub(crate) v: PolyBytes<DV>,
}

/// The two 32-byte halves of a SHA3-512 output, `G(..) = (a, b)`.
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct Halves {
    pub(crate) a: [u8; 32],
    pub(crate) b: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn sizes_match_fips_203() {
        assert_eq!(size_of::<EncapsKey<2>>(), 800);
        assert_eq!(size_of::<DecapsKey<2>>(), 1632);
        assert_eq!(size_of::<Ciphertext<2, 10, 4>>(), 768);
        assert_eq!(size_of::<EncapsKey<3>>(), 1184);
        assert_eq!(size_of::<DecapsKey<3>>(), 2400);
        assert_eq!(size_of::<Ciphertext<3, 10, 4>>(), 1088);
        assert_eq!(size_of::<EncapsKey<4>>(), 1568);
        assert_eq!(size_of::<DecapsKey<4>>(), 3168);
        assert_eq!(size_of::<Ciphertext<4, 11, 5>>(), 1568);
    }
}
