//! KeyGen_internal / Sign_internal / Verify_internal (FIPS 204 Algs
//! 6, 7, 8), generic over the parameter set `(K, L)` and the
//! personality `P` (`Nct` / `Ct`). Per-set facades in
//! [`crate::ml_dsa_44`] / [`crate::ml_dsa_65`] / [`crate::ml_dsa_87`]
//! instantiate `P = Ct` for KeyGen/Sign and `P = Nct` for Verify —
//! Verify's inputs are public, so the variable-time REDC finalize
//! leaks nothing.

use const_num_traits::Personality;
use zeroize::Zeroizing;

use crate::blinding;
use crate::encoding;
use crate::field_ext::FieldExt;
use crate::hashing::shake256;
use crate::ntt;
use crate::params::{
    D, MAX_CTILDE_BYTES, MAX_W1_PACKED_BYTES, N, Params, Q, Q_N_PRIME, Q_R2_MOD_Q,
    SEED_EXPAND_BYTES, abs_centered,
};
use crate::poly::Poly;
use crate::polyvec::PolyVec;
use crate::rounding::{high_bits, low_bits, make_hint, power2round_vec};
use crate::sampling::{expand_a, expand_mask, expand_s, rej_ntt_poly, sample_in_ball};
use crate::sb::{sb_add, sb_sub};
use modmath::basic;

/// KeyGen_internal (FIPS 204 Alg 6), generic over personality `P`.
///
/// `xi` is the secret 32-byte seed. `pk_out` is filled with the
/// canonical pk byte string; `sk_out` with the canonical sk byte
/// string. Returns `Err(EncodeError::BufferTooSmall)` if either
/// output length doesn't match the parameter set.
pub fn keygen_internal_impl<const K: usize, const L: usize, P>(
    params: &Params<K, L>,
    xi: &[u8; 32],
    pk_out: &mut [u8],
    sk_out: &mut [u8],
) -> Result<(), encoding::EncodeError>
where
    P: Personality + FieldExt<P>,
{
    if pk_out.len() != params.pk_bytes || sk_out.len() != params.sk_bytes {
        return Err(encoding::EncodeError::BufferTooSmall);
    }

    // Everything derived from `xi` is zeroize-on-drop; `rho` is public
    // (it lands in pk).
    let mut seed_out = Zeroizing::new([0u8; SEED_EXPAND_BYTES]);
    shake256(&[xi, &[K as u8], &[L as u8]], &mut *seed_out);
    let mut rho = [0u8; 32];
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    let mut big_k = Zeroizing::new([0u8; 32]);
    rho.copy_from_slice(&seed_out[..32]);
    rho_prime.copy_from_slice(&seed_out[32..96]);
    big_k.copy_from_slice(&seed_out[96..128]);

    let (s1, s2) = expand_s::<K, L>(&rho_prime, params.eta);
    let s1: Zeroizing<PolyVec<u32, L>> = Zeroizing::new(s1);
    let s2: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(s2);

    let mut s1_hat: Zeroizing<PolyVec<u32, L>> = Zeroizing::new(*s1);
    for i in 0..L {
        ntt::ntt::<P>(&mut s1_hat.v[i]);
    }

    // Stream A_hat cells on the fly via rej_ntt_poly; materializing
    // the full K×L matrix would burn up to ~56 KiB stack on ML-DSA-87
    // and keygen visits each cell exactly once anyway.
    let mut t: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
    for i in 0..K {
        let mut acc = Poly::<u32>::zero();
        for j in 0..L {
            let a_ij = rej_ntt_poly(&rho, j as u8, i as u8);
            let p = ntt::mul_ntt::<P>(&a_ij, &s1_hat.v[j]);
            for n in 0..N {
                acc.coeffs[n] = sb_add(acc.coeffs[n], p.coeffs[n], Q);
            }
        }
        ntt::inv_ntt::<P>(&mut acc);
        for n in 0..N {
            acc.coeffs[n] = sb_add(acc.coeffs[n], s2.v[i].coeffs[n], Q);
        }
        t.v[i] = acc;
    }
    let (t1, t0) = power2round_vec(&t);
    let t0: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(t0);

    encoding::pk_encode(&rho, &t1, pk_out)?;
    let mut tr = [0u8; 64];
    shake256(&[pk_out], &mut tr);
    encoding::sk_encode(params, &rho, &big_k, &tr, &s1, &s2, &t0, sk_out)?;
    Ok(())
}

/// Sign_internal (FIPS 204 Alg 7), generic over personality `P`.
///
/// Single-slice `m_prime` shim around [`sign_internal_impl_pieces`].
/// External callers building `M'` from `(message, ctx)` should use
/// the `sign` / `hash_sign` wrappers on the per-set facade.
#[cfg(feature = "acvp")]
pub fn sign_internal_impl<const K: usize, const L: usize, P>(
    params: &Params<K, L>,
    sk: &[u8],
    m_prime: &[u8],
    rnd: &[u8; 32],
    sig_out: &mut [u8],
) -> Result<(), encoding::EncodeError>
where
    P: Personality + FieldExt<P>,
{
    sign_internal_impl_pieces::<K, L, P>(params, sk, &[m_prime], rnd, sig_out)
}

/// The largest number of `M'` pieces sign and verify accept: the absorb
/// list is a fixed-size array (no_std, no resize).
const MAX_M_PRIME_PIECES: usize = 6;

/// `mu = H(tr || M', 64)` (FIPS 204 Alg 7 line 6, Alg 8 line 7) with `M'`
/// given in pieces. `false`, with `mu` untouched, for more than
/// [`MAX_M_PRIME_PIECES`] pieces.
fn absorb_mu(tr: &[u8; 64], m_prime_pieces: &[&[u8]], mu: &mut [u8; 64]) -> bool {
    let mut absorb: [&[u8]; MAX_M_PRIME_PIECES + 1] = [&[]; MAX_M_PRIME_PIECES + 1];
    let Some(list) = absorb.get_mut(..1 + m_prime_pieces.len()) else {
        return false;
    };
    let Some((first, rest)) = list.split_first_mut() else {
        return false;
    };
    *first = tr;
    for (slot, piece) in rest.iter_mut().zip(m_prime_pieces) {
        *slot = piece;
    }
    shake256(list, mu);
    true
}

/// Same as [`sign_internal_impl`] but absorbs `M'` from a slice of
/// byte slices, so callers (per-set `sign` / `hash_sign`, TLS
/// transcripts) don't have to materialize a contiguous `M'` on stack.
/// `m_prime_pieces.len()` is capped at 6 because the absorb buffer is
/// a fixed-size array (no_std, no resize); overflow leaves `sig_out`
/// untouched.
pub fn sign_internal_impl_pieces<const K: usize, const L: usize, P>(
    params: &Params<K, L>,
    sk: &[u8],
    m_prime_pieces: &[&[u8]],
    rnd: &[u8; 32],
    sig_out: &mut [u8],
) -> Result<(), encoding::EncodeError>
where
    P: Personality + FieldExt<P>,
{
    // BufferTooSmall multiplexes three shape contracts here: caller's
    // sk / sig_out lengths must match params, and the M' absorb list
    // must fit the fixed-size scratch array. Each is structurally
    // guaranteed by the per-set facade — surfaced rather than panicked.
    if sk.len() != params.sk_bytes
        || sig_out.len() != params.sig_bytes
        || m_prime_pieces.len() > MAX_M_PRIME_PIECES
    {
        return Err(encoding::EncodeError::BufferTooSmall);
    }

    let mut rho = [0u8; 32];
    let mut big_k = Zeroizing::new([0u8; 32]);
    let mut tr = Zeroizing::new([0u8; 64]);
    rho.copy_from_slice(sk.get(..32).ok_or(encoding::EncodeError::BufferTooSmall)?);
    big_k.copy_from_slice(
        sk.get(32..64)
            .ok_or(encoding::EncodeError::BufferTooSmall)?,
    );
    tr.copy_from_slice(
        sk.get(64..128)
            .ok_or(encoding::EncodeError::BufferTooSmall)?,
    );

    // Default: NTT s1/s2/t0 up front so the c·s_hat / c·t0_hat products
    // across the kappa loop stay in Mont domain; the three PolyVecs
    // persist for the whole function (cycle-optimized). `lowmem`:
    // leave the secrets encoded in `sk` behind a borrow-only reader and
    // re-derive one row per retry below (stack-optimized).
    #[cfg(not(feature = "lowmem"))]
    let (mut s1_hat, mut s2_hat, mut t0_hat) = {
        let mut s1_hat: Zeroizing<PolyVec<u32, L>> = Zeroizing::new(PolyVec::zero());
        let mut s2_hat: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
        let mut t0_hat: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
        encoding::decode_sk_secrets(params, sk, &mut s1_hat, &mut s2_hat, &mut t0_hat)?;
        for i in 0..L {
            ntt::ntt::<P>(&mut s1_hat.v[i]);
        }
        for i in 0..K {
            ntt::ntt::<P>(&mut s2_hat.v[i]);
            ntt::ntt::<P>(&mut t0_hat.v[i]);
        }
        (s1_hat, s2_hat, t0_hat)
    };
    #[cfg(feature = "lowmem")]
    let sk_reader = encoding::SkSecretReader::new(params, sk)?;

    let a_hat = expand_a::<K, L>(&rho);

    // Multiplicative DPA blinding: blind s_hat / t0_hat by r_mont and
    // c_hat by r_inv_mont inside each kappa retry. `(c · r_inv) · (s · r)
    // ≡ c · s`, so the signature is unchanged; the multiplier sees
    // `s · r` instead of `s`. `r` never leaves the function. Default
    // blinds the persistent secrets once here; `lowmem` blinds each row
    // as it is re-derived in the loop.
    let (r_mont, r_inv_mont) =
        blinding::derive_pair::<P>(&[rnd, b"krabipqc/sign-blind"], Q, Q_N_PRIME, Q_R2_MOD_Q);
    #[cfg(not(feature = "lowmem"))]
    {
        blinding::scale_polyvec_mont::<P, L>(&mut s1_hat, r_mont, Q, Q_N_PRIME);
        blinding::scale_polyvec_mont::<P, K>(&mut s2_hat, r_mont, Q, Q_N_PRIME);
        blinding::scale_polyvec_mont::<P, K>(&mut t0_hat, r_mont, Q, Q_N_PRIME);
    }

    let mut mu = Zeroizing::new([0u8; 64]);
    if !absorb_mu(&tr, m_prime_pieces, &mut mu) {
        return Err(encoding::EncodeError::BufferTooSmall);
    }

    let mut rho_pp = Zeroizing::new([0u8; 64]);
    shake256(&[&*big_k, rnd, &*mu], &mut *rho_pp);

    let mut kappa: u16 = 0;
    let mut w1_buf = [0u8; MAX_W1_PACKED_BYTES];
    let w1_len = K * 32 * params.w1_bits;
    let w1_packed = w1_buf
        .get_mut(..w1_len)
        .ok_or(encoding::EncodeError::BufferTooSmall)?;

    let mut c_tilde_buf = [0u8; MAX_CTILDE_BYTES];
    let c_tilde = c_tilde_buf
        .get_mut(..params.ctilde_bytes)
        .ok_or(encoding::EncodeError::BufferTooSmall)?;

    // sig_out layout:
    //   [0 .. ctilde_bytes)                       c_tilde (written on accept)
    //   [ctilde_bytes .. + L*z_chunk)              z, row by row
    //   [ctilde_bytes + L*z_chunk .. + omega + K)  hint
    let sig_z_off = params.ctilde_bytes;
    let z_pack_bits = 1 + params.gamma1_bits;
    let z_chunk = 32 * z_pack_bits;
    let z_pack_b = params.gamma1;
    let sig_hint_off = sig_z_off + L * z_chunk;
    let w1_chunk = 32 * params.w1_bits;

    // Reuse scratch across kappa retries so peak stack stays flat.
    let mut y: Zeroizing<PolyVec<u32, L>> = Zeroizing::new(PolyVec::zero());
    let mut tmp_l: Zeroizing<PolyVec<u32, L>> = Zeroizing::new(PolyVec::zero());
    let mut w_buf: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());

    loop {
        *y = expand_mask::<L>(&rho_pp, kappa, params.gamma1, params.gamma1_bits)?;

        *tmp_l = *y;
        for i in 0..L {
            ntt::ntt::<P>(&mut tmp_l.v[i]);
        }

        for i in 0..K {
            let mut acc = Poly::<u32>::zero();
            for j in 0..L {
                let p = ntt::mul_ntt::<P>(&a_hat.rows[i].v[j], &tmp_l.v[j]);
                acc = acc.add(&p, Q);
            }
            w_buf.v[i] = acc;
        }
        for i in 0..K {
            ntt::inv_ntt::<P>(&mut w_buf.v[i]);
        }

        // Pack w1 rows straight into the challenge-hash input so the
        // loop never materializes a PolyVec<K> worth of scratch.
        let mut w1_row = Poly::<u32>::zero();
        for i in 0..K {
            for j in 0..N {
                w1_row.coeffs[j] = high_bits(w_buf.v[i].coeffs[j], params.gamma2);
            }
            let slot = w1_packed
                .get_mut(i * w1_chunk..(i + 1) * w1_chunk)
                .ok_or(encoding::EncodeError::BufferTooSmall)?;
            encoding::simple_bit_pack(&w1_row, params.w1_bits, slot)?;
        }
        shake256(&[&*mu, w1_packed], c_tilde);

        // c_tilde is public but c_hat carries secret-mixed Mont-form
        // bytes through s_hat products, so it zeroizes on exit.
        let mut c_hat: Zeroizing<Poly<u32>> = Zeroizing::new(sample_in_ball(c_tilde, params.tau));
        ntt::ntt::<P>(&mut c_hat);
        blinding::scale_mont::<P>(&mut c_hat, r_inv_mont, Q, Q_N_PRIME);

        let mut z_norm = 0u32;
        for i in 0..L {
            #[cfg(feature = "lowmem")]
            let s1_hat_i: Zeroizing<Poly<u32>> = {
                let mut p = Zeroizing::new(sk_reader.s1_row(i)?);
                ntt::ntt::<P>(&mut p);
                blinding::scale_mont::<P>(&mut p, r_mont, Q, Q_N_PRIME);
                p
            };
            #[cfg(feature = "lowmem")]
            let s1_src = &*s1_hat_i;
            #[cfg(not(feature = "lowmem"))]
            let s1_src = &s1_hat.v[i];
            let mut row: Zeroizing<Poly<u32>> = Zeroizing::new(ntt::mul_ntt::<P>(s1_src, &c_hat));
            ntt::inv_ntt::<P>(&mut row);
            for j in 0..N {
                row.coeffs[j] = sb_add(y.v[i].coeffs[j], row.coeffs[j], Q);
            }
            for &c in &row.coeffs {
                let a = abs_centered(c, Q);
                if a > z_norm {
                    z_norm = a;
                }
            }
            let slot = sig_out
                .get_mut(sig_z_off + i * z_chunk..sig_z_off + (i + 1) * z_chunk)
                .ok_or(encoding::EncodeError::BufferTooSmall)?;
            encoding::bit_pack(&row, z_pack_b, z_pack_bits, slot)?;
        }

        for i in 0..K {
            #[cfg(feature = "lowmem")]
            let s2_hat_i: Zeroizing<Poly<u32>> = {
                let mut p = Zeroizing::new(sk_reader.s2_row(i)?);
                ntt::ntt::<P>(&mut p);
                blinding::scale_mont::<P>(&mut p, r_mont, Q, Q_N_PRIME);
                p
            };
            #[cfg(feature = "lowmem")]
            let s2_src = &*s2_hat_i;
            #[cfg(not(feature = "lowmem"))]
            let s2_src = &s2_hat.v[i];
            let mut cs2_row: Zeroizing<Poly<u32>> =
                Zeroizing::new(ntt::mul_ntt::<P>(s2_src, &c_hat));
            ntt::inv_ntt::<P>(&mut cs2_row);
            for j in 0..N {
                w_buf.v[i].coeffs[j] = sb_sub(w_buf.v[i].coeffs[j], cs2_row.coeffs[j], Q);
            }
        }

        let mut r0_norm = 0u32;
        for v in &w_buf.v {
            for &c in &v.coeffs {
                let a = abs_centered(low_bits(c, params.gamma2), Q);
                if a > r0_norm {
                    r0_norm = a;
                }
            }
        }
        if !(z_norm < params.gamma1 - params.beta && r0_norm < params.gamma2.value() - params.beta)
        {
            // wrapping_add: u16::MAX / L ≈ 9000–16000 retries needed to wrap;
            // rejection probability per attempt is ~1/2^128, so overflow is not reachable.
            kappa = kappa.wrapping_add(L as u16);
            continue;
        }

        let hint_section = sig_out
            .get_mut(sig_hint_off..sig_hint_off + params.omega + K)
            .ok_or(encoding::EncodeError::BufferTooSmall)?;
        hint_section.fill(0);
        let mut idx = 0usize;
        let mut weight: u32 = 0;
        let mut ct0_norm = 0u32;
        let mut hint_overflow = false;
        for i in 0..K {
            #[cfg(feature = "lowmem")]
            let t0_hat_i: Zeroizing<Poly<u32>> = {
                let mut p = Zeroizing::new(sk_reader.t0_row(i)?);
                ntt::ntt::<P>(&mut p);
                blinding::scale_mont::<P>(&mut p, r_mont, Q, Q_N_PRIME);
                p
            };
            #[cfg(feature = "lowmem")]
            let t0_src = &*t0_hat_i;
            #[cfg(not(feature = "lowmem"))]
            let t0_src = &t0_hat.v[i];
            let mut ct0_row: Zeroizing<Poly<u32>> =
                Zeroizing::new(ntt::mul_ntt::<P>(t0_src, &c_hat));
            ntt::inv_ntt::<P>(&mut ct0_row);
            for j in 0..N {
                let ct0_ij = ct0_row.coeffs[j];
                let a = abs_centered(ct0_ij, Q);
                if a > ct0_norm {
                    ct0_norm = a;
                }
                let w_arg = sb_add(w_buf.v[i].coeffs[j], ct0_ij, Q);
                let z_arg = sb_sub(0, ct0_ij, Q);
                let b = make_hint(z_arg, w_arg, params.gamma2);
                if b == 1 {
                    if idx < params.omega {
                        hint_section[idx] = j as u8;
                    } else {
                        hint_overflow = true;
                    }
                    idx += 1;
                }
                weight += b as u32;
            }
            let count = core::cmp::min(idx, params.omega);
            hint_section[params.omega + i] = count as u8;
        }
        if !(ct0_norm < params.gamma2.value()
            && (weight as usize) <= params.omega
            && !hint_overflow)
        {
            kappa = kappa.wrapping_add(L as u16); // same bound as above
            continue;
        }

        let ctilde_slot = sig_out
            .get_mut(..params.ctilde_bytes)
            .ok_or(encoding::EncodeError::BufferTooSmall)?;
        ctilde_slot.copy_from_slice(c_tilde);
        return Ok(());
    }
}

/// Single-slice `M'` shim around [`verify_internal_impl_pieces`].
#[cfg(feature = "acvp")]
pub fn verify_internal_impl<const K: usize, const L: usize, P>(
    params: &Params<K, L>,
    pk: &[u8],
    m_prime: &[u8],
    sig: &[u8],
) -> bool
where
    P: Personality + FieldExt<P>,
{
    verify_internal_impl_pieces::<K, L, P>(params, pk, &[m_prime], sig)
}

/// Same as [`verify_internal_impl`] but absorbs `M'` from a slice of
/// byte slices, so callers (per-set `verify`, TLS transcripts) don't
/// have to materialize a contiguous `M'` on stack.
pub fn verify_internal_impl_pieces<const K: usize, const L: usize, P>(
    params: &Params<K, L>,
    pk: &[u8],
    m_prime_pieces: &[&[u8]],
    sig: &[u8],
) -> bool
where
    P: Personality + FieldExt<P>,
{
    if m_prime_pieces.len() > MAX_M_PRIME_PIECES
        || pk.len() != params.pk_bytes
        || sig.len() != params.sig_bytes
    {
        return false;
    }

    let Some(rho) = pk.first_chunk::<32>() else {
        return false;
    };
    let Some(c_tilde) = sig.get(..params.ctilde_bytes) else {
        return false;
    };
    let Some(hint) = encoding::sig_hint::<K, L>(params, sig) else {
        return false;
    };

    // `z` is decoded whole because every result row references all L
    // rows in the matrix-vector product below; streaming would
    // multiply the per-row SHAKE cost by K.
    let mut z = PolyVec::<u32, L>::zero();
    for i in 0..L {
        let Ok(row) = encoding::sig_z_row::<K, L>(params, sig, i) else {
            return false;
        };
        z.v[i] = row;
    }
    let z_bound = params.gamma1 - params.beta;
    for poly in z.v.iter() {
        for c in poly.coeffs.iter() {
            if abs_centered(*c, Q) >= z_bound {
                return false;
            }
        }
    }

    let mut tr = [0u8; 64];
    shake256(&[pk], &mut tr);
    let mut mu = [0u8; 64];
    if !absorb_mu(&tr, m_prime_pieces, &mut mu) {
        return false;
    }

    let mut c_hat = sample_in_ball(c_tilde, params.tau);
    ntt::ntt::<P>(&mut c_hat);

    for i in 0..L {
        ntt::ntt::<P>(&mut z.v[i]);
    }

    let two_d = 1u32 << D;

    let mut w1_buf = [0u8; MAX_W1_PACKED_BYTES];
    let w1_len = K * 32 * params.w1_bits;
    let Some(w1_packed) = w1_buf.get_mut(..w1_len) else {
        return false;
    };
    let w1_chunk = 32 * params.w1_bits;

    for (i, hint_row) in hint.rows().enumerate() {
        let mut row = Poly::<u32>::zero();
        for j in 0..L {
            let a_ij = rej_ntt_poly(rho, j as u8, i as u8);
            let p = ntt::mul_ntt::<P>(&a_ij, &z.v[j]);
            row = row.add(&p, Q);
        }

        let Ok(mut t1_row) = encoding::pk_t1_row(pk, i) else {
            return false;
        };
        for k in 0..N {
            t1_row.coeffs[k] = basic::mul(t1_row.coeffs[k], two_d, Q);
        }
        ntt::ntt::<P>(&mut t1_row);
        let ct1 = ntt::mul_ntt::<P>(&c_hat, &t1_row);
        for k in 0..N {
            row.coeffs[k] = sb_sub(row.coeffs[k], ct1.coeffs[k], Q);
        }

        ntt::inv_ntt::<P>(&mut row);

        // Walk the row's hint positions once; they are strictly
        // increasing, so the head of the remaining slice tracks h(k)
        // without rescanning the row for each k.
        let mut rem = hint_row;
        for k in 0..N {
            let h = match rem.split_first() {
                Some((&pos, tail)) if usize::from(pos) == k => {
                    rem = tail;
                    1
                }
                _ => 0,
            };
            row.coeffs[k] = crate::rounding::use_hint(h, row.coeffs[k], params.gamma2);
        }

        // w1_packed is sized exactly to `K * w1_chunk` above; any
        // failure here is a crate-internal invariant violation that
        // surfaces as a verify-reject rather than a panic.
        let Some(slot) = w1_packed.get_mut(i * w1_chunk..(i + 1) * w1_chunk) else {
            return false;
        };
        if encoding::simple_bit_pack(&row, params.w1_bits, slot).is_err() {
            return false;
        }
    }

    let mut c_tilde_prime_buf = [0u8; MAX_CTILDE_BYTES];
    let Some(c_tilde_prime) = c_tilde_prime_buf.get_mut(..params.ctilde_bytes) else {
        return false;
    };
    shake256(&[&mu, w1_packed], c_tilde_prime);

    c_tilde == c_tilde_prime
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{ML_DSA_44, ML_DSA_65, ML_DSA_87};
    use const_num_traits::{Ct, Nct};

    fn message_prime(ctx: &[u8], m: &[u8]) -> Vec<u8> {
        // FIPS 204 §5.2 M': 0x00 || |ctx| || ctx || M.
        assert!(ctx.len() <= 255);
        let mut out = Vec::with_capacity(2 + ctx.len() + m.len());
        out.push(0);
        out.push(ctx.len() as u8);
        out.extend_from_slice(ctx);
        out.extend_from_slice(m);
        out
    }

    fn roundtrip<const K: usize, const L: usize>(params: &Params<K, L>) {
        let xi = [0x42u8; 32];
        let mut pk = vec![0u8; params.pk_bytes];
        let mut sk = vec![0u8; params.sk_bytes];
        keygen_internal_impl::<K, L, Nct>(params, &xi, &mut pk, &mut sk).unwrap();
        let mp = message_prime(b"", b"hello mldsa");
        let mut sig = vec![0u8; params.sig_bytes];
        sign_internal_impl_pieces::<K, L, Nct>(params, &sk, &[&mp], &[0xC3u8; 32], &mut sig)
            .unwrap();
        assert!(verify_internal_impl_pieces::<K, L, Nct>(
            params,
            &pk,
            &[&mp],
            &sig
        ));
        let mp_bad = message_prime(b"", b"different message");
        assert!(!verify_internal_impl_pieces::<K, L, Nct>(
            params,
            &pk,
            &[&mp_bad],
            &sig
        ));
    }

    #[test]
    fn roundtrip_44() {
        roundtrip(&ML_DSA_44);
    }
    #[test]
    fn roundtrip_65() {
        roundtrip(&ML_DSA_65);
    }
    #[test]
    fn roundtrip_87() {
        roundtrip(&ML_DSA_87);
    }

    #[test]
    fn wrong_pk_rejected_44() {
        let mut pk1 = vec![0u8; ML_DSA_44.pk_bytes];
        let mut sk1 = vec![0u8; ML_DSA_44.sk_bytes];
        let mut pk2 = vec![0u8; ML_DSA_44.pk_bytes];
        let mut sk2 = vec![0u8; ML_DSA_44.sk_bytes];
        keygen_internal_impl::<4, 4, Nct>(&ML_DSA_44, &[1u8; 32], &mut pk1, &mut sk1).unwrap();
        keygen_internal_impl::<4, 4, Nct>(&ML_DSA_44, &[2u8; 32], &mut pk2, &mut sk2).unwrap();
        let mp = message_prime(b"", b"msg");
        let mut sig = vec![0u8; ML_DSA_44.sig_bytes];
        sign_internal_impl_pieces::<4, 4, Nct>(&ML_DSA_44, &sk1, &[&mp], &[0u8; 32], &mut sig)
            .unwrap();
        assert!(verify_internal_impl_pieces::<4, 4, Nct>(
            &ML_DSA_44,
            &pk1,
            &[&mp],
            &sig
        ));
        assert!(!verify_internal_impl_pieces::<4, 4, Nct>(
            &ML_DSA_44,
            &pk2,
            &[&mp],
            &sig
        ));
    }

    /// Each malformed-hint rule rejects a signature that verifies
    /// untampered. The hint is the last `omega + K` bytes of the signature.
    fn malformed_hint_rejected<const K: usize, const L: usize>(params: &Params<K, L>) {
        let mut pk = vec![0u8; params.pk_bytes];
        let mut sk = vec![0u8; params.sk_bytes];
        keygen_internal_impl::<K, L, Nct>(params, &[3u8; 32], &mut pk, &mut sk).unwrap();
        let mp = message_prime(b"", b"msg");
        let mut sig = vec![0u8; params.sig_bytes];
        sign_internal_impl_pieces::<K, L, Nct>(params, &sk, &[&mp], &[0u8; 32], &mut sig).unwrap();
        let verify =
            |sig: &[u8]| verify_internal_impl_pieces::<K, L, Nct>(params, &pk, &[&mp], sig);
        assert!(verify(&sig));

        let hint_off = params.sig_bytes - params.omega - K;
        let ends = hint_off + params.omega;
        let weight = usize::from(sig[ends + K - 1]);
        assert!(
            weight >= 2 && weight < params.omega,
            "seed gives a usable hint"
        );
        // Each corruption must be caught by hint parsing itself, not only
        // by the later c_tilde comparison.
        let rejected = |f: &dyn Fn(&mut [u8])| {
            let mut t = sig.clone();
            f(&mut t);
            encoding::sig_hint::<K, L>(params, &t).is_none() && !verify(&t)
        };
        let over_omega = params.omega as u8 + 1;
        // Last end index past omega.
        assert!(rejected(&|t| t[ends + K - 1] = over_omega));
        // First end index past omega.
        assert!(rejected(&|t| t[ends] = over_omega));
        // An end index below the one before it.
        assert!(rejected(&|t| {
            t[ends] = t[ends + K - 1];
            t[ends + 1] = 0;
        }));
        // Nonzero unused position byte.
        assert!(rejected(&|t| t[hint_off + params.omega - 1] = 1));
        // Within the first row that has two positions: swapped, and repeated.
        let mut start = 0;
        let row = (0..K).map(|i| usize::from(sig[ends + i])).find_map(|end| {
            let r = (start, end);
            start = end;
            (end - r.0 >= 2).then_some(r.0)
        });
        let first = hint_off + row.expect("seed gives a row with two positions");
        assert!(rejected(&|t| t.swap(first, first + 1)));
        assert!(rejected(&|t| t[first + 1] = t[first]));
        // Truncated signature.
        assert!(!verify(&sig[..sig.len() - 1]));
    }

    #[test]
    fn absorb_mu_piece_limit() {
        let tr = [7u8; 64];
        let piece: &[u8] = b"ab";
        // Zero pieces absorb tr alone.
        let mut mu = [0u8; 64];
        assert!(absorb_mu(&tr, &[], &mut mu));
        let mut expect = [0u8; 64];
        shake256(&[&tr], &mut expect);
        assert_eq!(mu, expect);
        // The pieces absorb as one concatenated M'.
        let pieces = [piece; MAX_M_PRIME_PIECES];
        assert!(absorb_mu(&tr, &pieces, &mut mu));
        shake256(&[&tr, &piece.repeat(MAX_M_PRIME_PIECES)], &mut expect);
        assert_eq!(mu, expect);
        // One piece too many is rejected and leaves mu untouched.
        let mut mu = [0x5au8; 64];
        assert!(!absorb_mu(&tr, &[piece; MAX_M_PRIME_PIECES + 1], &mut mu));
        assert_eq!(mu, [0x5au8; 64]);
    }

    /// Sign and verify reject more than `MAX_M_PRIME_PIECES` pieces of `M'`.
    #[test]
    fn too_many_m_prime_pieces_rejected() {
        let mut pk = vec![0u8; ML_DSA_44.pk_bytes];
        let mut sk = vec![0u8; ML_DSA_44.sk_bytes];
        keygen_internal_impl::<4, 4, Nct>(&ML_DSA_44, &[1u8; 32], &mut pk, &mut sk).unwrap();
        let piece: &[u8] = b"m";
        let mut sig = vec![0u8; ML_DSA_44.sig_bytes];
        let pieces = [piece; MAX_M_PRIME_PIECES];
        sign_internal_impl_pieces::<4, 4, Nct>(&ML_DSA_44, &sk, &pieces, &[0u8; 32], &mut sig)
            .unwrap();
        assert!(verify_internal_impl_pieces::<4, 4, Nct>(
            &ML_DSA_44, &pk, &pieces, &sig
        ));

        let too_many = [piece; MAX_M_PRIME_PIECES + 1];
        assert_eq!(
            sign_internal_impl_pieces::<4, 4, Nct>(
                &ML_DSA_44, &sk, &too_many, &[0u8; 32], &mut sig
            ),
            Err(encoding::EncodeError::BufferTooSmall)
        );
        assert!(!verify_internal_impl_pieces::<4, 4, Nct>(
            &ML_DSA_44, &pk, &too_many, &sig
        ));
    }

    #[test]
    fn malformed_hint_rejected_all_sets() {
        malformed_hint_rejected(&ML_DSA_44);
        malformed_hint_rejected(&ML_DSA_65);
        malformed_hint_rejected(&ML_DSA_87);
    }

    /// Same inputs through `Nct` and `Ct` must produce byte-identical
    /// pk/sk/sig — load-bearing for routing Sign through `Ct` and
    /// Verify through `Nct` without diverging on output bytes.
    fn cross_personality_equiv<const K: usize, const L: usize>(params: &Params<K, L>) {
        let xi = [0x77u8; 32];
        let mut pk_nct = vec![0u8; params.pk_bytes];
        let mut sk_nct = vec![0u8; params.sk_bytes];
        let mut pk_ct = vec![0u8; params.pk_bytes];
        let mut sk_ct = vec![0u8; params.sk_bytes];
        keygen_internal_impl::<K, L, Nct>(params, &xi, &mut pk_nct, &mut sk_nct).unwrap();
        keygen_internal_impl::<K, L, Ct>(params, &xi, &mut pk_ct, &mut sk_ct).unwrap();
        assert_eq!(pk_nct, pk_ct, "pk Nct/Ct mismatch");
        assert_eq!(sk_nct, sk_ct, "sk Nct/Ct mismatch");

        let mp = message_prime(b"ctx", b"x-personality msg");
        let rnd = [0x29u8; 32];
        let mut sig_nct = vec![0u8; params.sig_bytes];
        let mut sig_ct = vec![0u8; params.sig_bytes];
        sign_internal_impl_pieces::<K, L, Nct>(params, &sk_nct, &[&mp], &rnd, &mut sig_nct)
            .unwrap();
        sign_internal_impl_pieces::<K, L, Ct>(params, &sk_ct, &[&mp], &rnd, &mut sig_ct).unwrap();
        assert_eq!(sig_nct, sig_ct, "signature Nct/Ct mismatch");

        assert!(verify_internal_impl_pieces::<K, L, Nct>(
            params,
            &pk_nct,
            &[&mp],
            &sig_nct
        ));
        assert!(verify_internal_impl_pieces::<K, L, Ct>(
            params,
            &pk_ct,
            &[&mp],
            &sig_ct
        ));
    }

    #[test]
    fn cross_personality_equiv_44() {
        cross_personality_equiv(&ML_DSA_44);
    }
    #[test]
    fn cross_personality_equiv_65() {
        cross_personality_equiv(&ML_DSA_65);
    }
    #[test]
    fn cross_personality_equiv_87() {
        cross_personality_equiv(&ML_DSA_87);
    }
}
