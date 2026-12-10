//! ML-KEM sampling (FIPS 203 §4.2):
//! * `SampleNTT` (Alg 6) — rejection sampling from a SHAKE-128 stream;
//!   produces an NTT-domain polynomial directly.
//! * `SamplePolyCBD_eta` (Alg 7) — centered binomial distribution, used
//!   for the secret/error polys.

use const_num_traits::Nct;
use zeroize::Zeroizing;

use crate::sb::sb_sub;

use crate::field_ext::FieldExt;
use crate::hashing::{Shake128Stream, Shake256Stream};
use crate::mlkem::params::{Eta, N, Q, Q_N_PRIME, Q_R2_MOD_Q};
use crate::poly::Poly;
use crate::polyvec::{PolyMatrix, PolyVec};

/// SampleNTT (Alg 6): rejection-sample 256 12-bit coefficients < q from
/// a SHAKE-128 stream over `seed || j || i` (32 + 1 + 1 = 34 bytes).
///
/// Squeezes one full SHAKE-128 rate-block (168 bytes = 56 triples = up to
/// 112 candidate coefficients) at a time instead of per-triple.
pub fn sample_ntt(rho: &[u8; 32], j: u8, i: u8) -> Poly<u32> {
    let mut out = Poly::<u32>::zero();
    let mut stream = Shake128Stream::new(&[rho, &[j], &[i]]);
    let mut block = [0u8; Shake128Stream::RATE];
    let mut block_pos = block.len();
    let mut idx = 0usize;
    while idx < N {
        if block_pos + 3 > block.len() {
            stream.squeeze(&mut block);
            block_pos = 0;
        }
        let b0 = block[block_pos] as u32;
        let b1 = block[block_pos + 1] as u32;
        let b2 = block[block_pos + 2] as u32;
        block_pos += 3;
        let d1 = b0 | ((b1 & 0x0F) << 8);
        let d2 = (b1 >> 4) | (b2 << 4);
        if d1 < Q {
            // NTT-domain convention: coefficients carry Montgomery form.
            out.coeffs[idx] = <Nct as FieldExt<Nct>>::reduce(d1, Q, Q_N_PRIME, Q_R2_MOD_Q);
            idx += 1;
        }
        if d2 < Q && idx < N {
            out.coeffs[idx] = <Nct as FieldExt<Nct>>::reduce(d2, Q, Q_N_PRIME, Q_R2_MOD_Q);
            idx += 1;
        }
    }
    out
}

/// SamplePolyCBD_2 (Alg 7, η = 2): each coefficient is `x - y` in
/// canonical Z_q, where `x` and `y` are sums of two consecutive bits.
/// One little-endian `u32` covers eight coefficients; adding its even and
/// odd bits leaves each two-bit sum in its own two-bit field.
fn cbd_eta2(bytes: &[u8; 128], out: &mut Poly<u32>) {
    const M: u32 = 0x5555_5555;
    for (src, dst) in bytes
        .as_chunks::<4>()
        .0
        .iter()
        .zip(out.coeffs.as_chunks_mut::<8>().0)
    {
        let t = u32::from_le_bytes(*src);
        let d = (t & M) + ((t >> 1) & M);
        for (j, c) in dst.iter_mut().enumerate() {
            let x = (d >> (4 * j)) & 3;
            let y = (d >> (4 * j + 2)) & 3;
            *c = sb_sub(x, y, Q);
        }
    }
}

/// SamplePolyCBD_3 (Alg 7, η = 3): as [`cbd_eta2`] with three-bit sums;
/// three bytes cover four coefficients.
fn cbd_eta3(bytes: &[u8; 192], out: &mut Poly<u32>) {
    const M: u32 = 0x0024_9249;
    for (src, dst) in bytes
        .as_chunks::<3>()
        .0
        .iter()
        .zip(out.coeffs.as_chunks_mut::<4>().0)
    {
        let [b0, b1, b2] = *src;
        let t = u32::from_le_bytes([b0, b1, b2, 0]);
        let d = (t & M) + ((t >> 1) & M) + ((t >> 2) & M);
        for (j, c) in dst.iter_mut().enumerate() {
            let x = (d >> (6 * j)) & 7;
            let y = (d >> (6 * j + 3)) & 7;
            *c = sb_sub(x, y, Q);
        }
    }
}

/// One PRF_eta + SamplePolyCBD_eta step: SHAKE-256-squeeze `64·η` bytes
/// from `s || b` into `out`. Writing through `out` lets callers sample
/// straight into their `Zeroizing` slots; a returned `Poly` would be
/// built in this frame and copied out, leaving an unwiped copy behind.
fn sample_cbd_into(out: &mut Poly<u32>, s: &[u8; 32], b: u8, eta: Eta) {
    // The squeezed bytes become secret coefficients.
    match eta {
        Eta::Two => {
            let mut buf = Zeroizing::new([0u8; Eta::Two.buf_len()]);
            Shake256Stream::new(&[s, &[b]]).squeeze(&mut *buf);
            cbd_eta2(&buf, out);
        }
        Eta::Three => {
            let mut buf = Zeroizing::new([0u8; Eta::Three.buf_len()]);
            Shake256Stream::new(&[s, &[b]]).squeeze(&mut *buf);
            cbd_eta3(&buf, out);
        }
    }
}

/// ExpandA (FIPS 203 §6.1.1): build the K×K matrix Â in NTT domain.
pub fn expand_a<const K: usize>(rho: &[u8; 32]) -> PolyMatrix<u32, K, K> {
    let mut m = PolyMatrix::<u32, K, K>::zero();
    for i in 0..K {
        for j in 0..K {
            // FIPS 203: A_hat[i,j] = SampleNTT(rho || j || i)
            m.rows[i].v[j] = sample_ntt(rho, j as u8, i as u8);
        }
    }
    m
}

/// Sample s and e — K-PKE.KeyGen step (FIPS 203 Alg 12 lines 7-12):
/// s_i = SamplePolyCBD_eta1(PRF_eta1(sigma, N))
/// e_i = SamplePolyCBD_eta1(PRF_eta1(sigma, N + K))
pub fn sample_se<const K: usize>(
    sigma: &[u8; 32],
    eta1: Eta,
    s: &mut PolyVec<u32, K>,
    e: &mut PolyVec<u32, K>,
) {
    for (i, p) in s.v.iter_mut().enumerate() {
        sample_cbd_into(p, sigma, i as u8, eta1);
    }
    for (i, p) in e.v.iter_mut().enumerate() {
        sample_cbd_into(p, sigma, (K + i) as u8, eta1);
    }
}

/// Sample r (= y in encrypt) and e2, skipping e1.
///
/// Used by the encrypt paths to avoid holding e1 on the stack while the
/// u-rows are being generated — each `e1[i]` is sampled on demand via
/// [`sample_e1_row`] instead. Saves K×1 KiB of peak stack vs the old
/// `sample_re` bundle.
///
/// Nonce assignment (FIPS 203 Alg 13 lines 8-15):
/// r_i  = CBD_eta1(PRF(r_seed, i))      for i in 0..K
/// e1_i = CBD_eta2(PRF(r_seed, K + i))  ← skipped here
/// e2   = CBD_eta2(PRF(r_seed, 2K))
pub(crate) fn sample_re_y_e2<const K: usize>(
    r_seed: &[u8; 32],
    eta1: Eta,
    eta2: Eta,
    r: &mut PolyVec<u32, K>,
    e2: &mut Poly<u32>,
) {
    for (i, p) in r.v.iter_mut().enumerate() {
        sample_cbd_into(p, r_seed, i as u8, eta1);
    }
    sample_cbd_into(e2, r_seed, (2 * K) as u8, eta2);
}

/// Sample the i-th e1 row on demand (FIPS 203 Alg 13 line 10).
///
/// Caller passes the loop index `i`; nonce is `K + i`.
pub(crate) fn sample_e1_row<const K: usize>(
    r_seed: &[u8; 32],
    i: usize,
    eta2: Eta,
    out: &mut Poly<u32>,
) {
    sample_cbd_into(out, r_seed, (K + i) as u8, eta2);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::params::Q;
    use crate::params::to_signed;

    #[test]
    fn sample_ntt_in_range() {
        let rho = [0u8; 32];
        let p = sample_ntt(&rho, 0, 0);
        for &c in &p.coeffs {
            assert!(c < Q);
        }
    }

    /// The bit-at-a-time reading of FIPS 203 Alg 7, against which the
    /// SWAR samplers are checked.
    fn reference_cbd(bytes: &[u8], eta: usize) -> Poly<u32> {
        let bit = |k: usize| ((bytes[k / 8] >> (k % 8)) & 1) as u32;
        let mut out = Poly::<u32>::zero();
        for (i, c) in out.coeffs.iter_mut().enumerate() {
            let base = i * 2 * eta;
            let x: u32 = (0..eta).map(|j| bit(base + j)).sum();
            let y: u32 = (0..eta).map(|j| bit(base + eta + j)).sum();
            *c = sb_sub(x, y, Q);
        }
        out
    }

    fn pseudo_random_buf<const L: usize>(seed: u64) -> [u8; L] {
        let mut state = seed;
        core::array::from_fn(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
    }

    fn assert_in_range(p: &Poly<u32>, eta: u32) {
        for &c in &p.coeffs {
            assert!(to_signed(c, Q).unsigned_abs() <= eta);
        }
    }

    #[test]
    fn cbd_matches_reference() {
        for seed in 0..16 {
            let mut p = Poly::<u32>::zero();
            let bytes = pseudo_random_buf::<128>(seed);
            cbd_eta2(&bytes, &mut p);
            assert_eq!(p, reference_cbd(&bytes, 2), "eta=2, seed={seed}");
            assert_in_range(&p, 2);

            let bytes = pseudo_random_buf::<192>(seed);
            cbd_eta3(&bytes, &mut p);
            assert_eq!(p, reference_cbd(&bytes, 3), "eta=3, seed={seed}");
            assert_in_range(&p, 3);
        }
    }

    #[test]
    fn cbd_extremes() {
        let mut p = Poly::<u32>::zero();
        // All ones: x = y = η for every coefficient.
        cbd_eta2(&[0xFF; 128], &mut p);
        assert_eq!(p, Poly::zero());
        cbd_eta3(&[0xFF; 192], &mut p);
        assert_eq!(p, Poly::zero());
        // Each byte holds two coefficients: 0x03 sets both x bits of the
        // first (+2), 0xC0 both y bits of the second (-2).
        cbd_eta2(&[0xC3; 128], &mut p);
        for (i, &c) in p.coeffs.iter().enumerate() {
            let want = if i % 2 == 0 { 2 } else { Q - 2 };
            assert_eq!(c, want, "i={i}");
        }
    }

    #[test]
    fn expand_a_smoke() {
        let rho = [1u8; 32];
        let a = expand_a::<3>(&rho);
        for row in &a.rows {
            for poly in &row.v {
                for &c in &poly.coeffs {
                    assert!(c < Q);
                }
            }
        }
    }

    #[test]
    fn sample_se_smoke() {
        let sigma = [2u8; 32];
        let mut s = PolyVec::<u32, 2>::zero();
        let mut e = PolyVec::<u32, 2>::zero();
        sample_se::<2>(&sigma, Eta::Three, &mut s, &mut e);
        for v in s.v.iter().chain(e.v.iter()) {
            for &c in &v.coeffs {
                assert!(to_signed(c, Q).unsigned_abs() <= 3);
            }
        }
    }
}
