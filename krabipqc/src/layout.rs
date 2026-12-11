//! Byte layouts of the FIPS 204 public and secret keys (§7.2, Alg 22 and
//! 24), as typed views over the per-set byte arrays.
//!
//! Every field is a byte array, so the structs have alignment 1 and no
//! padding. `zerocopy::transmute_mut!` casts a `[u8; N]` to one of them and
//! fails to compile unless the sizes match, so the encoders write fields
//! and cannot run out of buffer.

use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::params::D;
use crate::poly::PolyBytes;

/// `pk = rho || SimpleBitPack_10(t1)`.
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct PublicKey<const K: usize> {
    pub(crate) rho: [u8; 32],
    pub(crate) t1: [PolyBytes<10>; K],
}

/// `sk = rho || K || tr || BitPack(s1) || BitPack(s2) || BitPack(t0)`, with
/// `S` = bitlen(2·eta) bits per `s1` / `s2` coefficient and `D` per `t0`
/// coefficient.
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(crate) struct SecretKey<const K: usize, const L: usize, const S: usize> {
    pub(crate) rho: [u8; 32],
    pub(crate) key: [u8; 32],
    pub(crate) tr: [u8; 64],
    pub(crate) s1: [PolyBytes<S>; L],
    pub(crate) s2: [PolyBytes<S>; K],
    pub(crate) t0: [PolyBytes<{ D as usize }>; K],
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    use core::mem::size_of;

    #[test]
    fn sizes_match_fips_204() {
        assert_eq!(size_of::<PublicKey<4>>(), ML_DSA_44.pk_bytes);
        assert_eq!(size_of::<SecretKey<4, 4, 3>>(), ML_DSA_44.sk_bytes);
        assert_eq!(size_of::<PublicKey<6>>(), ML_DSA_65.pk_bytes);
        assert_eq!(size_of::<SecretKey<6, 5, 4>>(), ML_DSA_65.sk_bytes);
        assert_eq!(size_of::<PublicKey<8>>(), ML_DSA_87.pk_bytes);
        assert_eq!(size_of::<SecretKey<8, 7, 3>>(), ML_DSA_87.sk_bytes);
    }
}
