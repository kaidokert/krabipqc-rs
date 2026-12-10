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
use crate::mlkem::params::{Eta, N, PRF_BUF_LEN, Q, Q_N_PRIME, Q_R2_MOD_Q};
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

/// SamplePolyCBD_eta (Alg 7): per coefficient, sum `eta` bits → x and
/// the next `eta` bits → y; emit `x - y ∈ [-eta, eta]` in canonical
/// Z_q. Reads the first `eta.buf_len()` (= 64·η) bytes of `bytes`.
///
/// Four coefficients take `8·η` bits, exactly `η` bytes, so each group of
/// four is read from one `u32` holding the next `η` bytes.
pub fn sample_poly_cbd(bytes: &[u8; PRF_BUF_LEN], eta: Eta) -> Poly<u32> {
    let mut out = Poly::<u32>::zero();
    let eta_val = eta.value();
    // 64 groups of η ≤ 3 bytes read at most PRF_BUF_LEN bytes, so `next`
    // never runs dry; the `if let` keeps that fact out of the panic path.
    let mut src = bytes.iter();
    for group in out.coeffs.as_chunks_mut::<4>().0 {
        let mut w = 0u32;
        for k in 0..eta_val {
            if let Some(&b) = src.next() {
                w |= (b as u32) << (8 * k);
            }
        }
        for c in group {
            let mut x = 0u32;
            let mut y = 0u32;
            for _ in 0..eta_val {
                x += w & 1;
                w >>= 1;
            }
            for _ in 0..eta_val {
                y += w & 1;
                w >>= 1;
            }
            *c = sb_sub(x, y, Q);
        }
    }
    out
}

/// One PRF_eta + SamplePolyCBD_eta step: SHAKE-256-squeeze `eta.buf_len()`
/// bytes from `s || b` and run them through the centered binomial
/// distribution. Callers don't move a [`PRF_BUF_LEN`]-byte array around by value.
fn sample_cbd_from_seed(s: &[u8; 32], b: u8, eta: Eta) -> Poly<u32> {
    // The squeezed bytes become CBD-sampled secret coefficients, so
    // wrap the scratch buffer in Zeroizing to clear it on return.
    let mut buf: Zeroizing<[u8; PRF_BUF_LEN]> = Zeroizing::new([0u8; PRF_BUF_LEN]);
    // Constant bounds: an out-of-range one fails to compile.
    let slot: &mut [u8] = match eta {
        Eta::Two => &mut buf[..Eta::Two.buf_len()],
        Eta::Three => &mut buf[..Eta::Three.buf_len()],
    };
    Shake256Stream::new(&[s, &[b]]).squeeze(slot);
    sample_poly_cbd(&buf, eta)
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
) -> (PolyVec<u32, K>, PolyVec<u32, K>) {
    let mut s = PolyVec::<u32, K>::zero();
    let mut e = PolyVec::<u32, K>::zero();
    for i in 0..K {
        s.v[i] = sample_cbd_from_seed(sigma, i as u8, eta1);
    }
    for i in 0..K {
        e.v[i] = sample_cbd_from_seed(sigma, (K + i) as u8, eta1);
    }
    (s, e)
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
) -> (PolyVec<u32, K>, Poly<u32>) {
    let mut r = PolyVec::<u32, K>::zero();
    for i in 0..K {
        r.v[i] = sample_cbd_from_seed(r_seed, i as u8, eta1);
    }
    let e2 = sample_cbd_from_seed(r_seed, (2 * K) as u8, eta2);
    (r, e2)
}

/// Sample the i-th e1 row on demand (FIPS 203 Alg 13 line 10).
///
/// Caller passes the loop index `i`; nonce is `K + i`.
pub(crate) fn sample_e1_row<const K: usize>(r_seed: &[u8; 32], i: usize, eta2: Eta) -> Poly<u32> {
    sample_cbd_from_seed(r_seed, (K + i) as u8, eta2)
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
    /// grouped sampler is checked.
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

    fn pseudo_random_buf(seed: u64) -> [u8; PRF_BUF_LEN] {
        let mut state = seed;
        core::array::from_fn(|_| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 56) as u8
        })
    }

    #[test]
    fn cbd_matches_reference() {
        for seed in 0..16 {
            let bytes = pseudo_random_buf(seed);
            for (eta, v) in [(Eta::Two, 2), (Eta::Three, 3)] {
                let p = sample_poly_cbd(&bytes, eta);
                assert_eq!(p, reference_cbd(&bytes, v), "eta={v}, seed={seed}");
                for &c in &p.coeffs {
                    assert!(to_signed(c, Q).unsigned_abs() <= v as u32);
                }
            }
        }
    }

    #[test]
    fn cbd_eta2_ignores_tail() {
        let mut bytes = pseudo_random_buf(7);
        let p = sample_poly_cbd(&bytes, Eta::Two);
        bytes[Eta::Two.buf_len()..].fill(0xFF);
        assert_eq!(sample_poly_cbd(&bytes, Eta::Two), p);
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
        let (s, e) = sample_se::<2>(&sigma, Eta::Three);
        for v in s.v.iter().chain(e.v.iter()) {
            for &c in &v.coeffs {
                assert!(to_signed(c, Q).unsigned_abs() <= 3);
            }
        }
    }
}
