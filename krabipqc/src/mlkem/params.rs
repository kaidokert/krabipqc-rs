//! ML-KEM scheme parameters and Z_q modulus (FIPS 203 §8 + Table 2).
//!
//! ML-KEM's modulus is q = 3329; the incomplete 7-layer NTT lives in
//! [`crate::mlkem::ntt`].
//!
//! Three parameter sets ship as `const` instances:
//! [`ML_KEM_512`], [`ML_KEM_768`], [`ML_KEM_1024`].

/// Modulus q = 2^8 * 13 + 1 = 3329.
pub const Q: u32 = 3329;

/// `-Q^-1 mod 2^32`, used by `wide::mul` Montgomery REDC.
pub const Q_N_PRIME: u32 = 2_488_732_927;

/// `R^2 mod Q` = `2^64 mod Q`, used by canonical-to-Mont conversion.
pub const Q_R2_MOD_Q: u32 = 2988;

/// Polynomial degree (same n as ML-DSA).
pub const N: usize = 256;

/// 256-th principal root of unity mod 3329 (FIPS 203 uses zeta = 17, a
/// primitive 256-th root; the incomplete NTT splits `R_q` into 128 copies
/// of `Z_q[X]/(X^2 − zeta^{2*BitRev_7(i)+1})`).
#[cfg(test)]
pub const ZETA: u32 = 17;

/// CBD parameter η — FIPS 203 only defines η ∈ {2, 3}; each value has its
/// own sampler and PRF length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eta {
    /// η = 2 — used by ML-KEM-768/1024 (eta1, eta2) and ML-KEM-512 (eta2).
    Two,
    /// η = 3 — used by ML-KEM-512 (eta1).
    Three,
}

impl Eta {
    /// Numeric value (2 or 3).
    #[inline]
    pub const fn value(self) -> u32 {
        match self {
            Eta::Two => 2,
            Eta::Three => 3,
        }
    }

    /// PRF output / CBD input length in bytes (64 · η).
    #[inline]
    pub const fn buf_len(self) -> usize {
        64 * self.value() as usize
    }
}

/// Per-parameter-set constants. `K` is the module rank; `DU` and `DV` are
/// the ciphertext's `u` and `v` compression widths, which the codecs need
/// at compile time.
///
/// `#[non_exhaustive]` prevents external code from constructing custom
/// (potentially invalid) parameter sets — only [`ML_KEM_512`],
/// [`ML_KEM_768`], [`ML_KEM_1024`] are reachable from outside the crate.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Params<const K: usize, const DU: usize, const DV: usize> {
    pub eta1: Eta,
    pub eta2: Eta,
}

/// Shared-secret length (always 32 bytes).
pub const SS_BYTES: usize = 32;

/// ML-KEM-512 (k=2, eta1=3, eta2=2, du=10, dv=4).
pub const ML_KEM_512: Params<2, 10, 4> = Params {
    eta1: Eta::Three,
    eta2: Eta::Two,
};

/// ML-KEM-768 (k=3, eta1=2, eta2=2, du=10, dv=4).
pub const ML_KEM_768: Params<3, 10, 4> = Params {
    eta1: Eta::Two,
    eta2: Eta::Two,
};

/// ML-KEM-1024 (k=4, eta1=2, eta2=2, du=11, dv=5).
pub const ML_KEM_1024: Params<4, 11, 5> = Params {
    eta1: Eta::Two,
    eta2: Eta::Two,
};

#[cfg(test)]
mod tests {
    use super::*;
    use modmath::basic;

    #[test]
    fn zeta_is_primitive_256th_root() {
        // zeta^128 = -1 mod q, zeta^256 = 1 mod q.
        assert_eq!(basic::exp(ZETA, 128, Q), Q - 1);
        assert_eq!(basic::exp(ZETA, 256, Q), 1);
    }
}
