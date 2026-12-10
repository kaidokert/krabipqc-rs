//! K-PKE: the IND-CPA-secure base scheme that ML-KEM wraps with the FO
//! transform. FIPS 203 Alg 12 (KeyGen), Alg 13 (Encrypt), Alg 14 (Decrypt).

use const_num_traits::Personality;
use zeroize::Zeroizing;

use crate::blinding;
use crate::encoding::EncodeError;
use crate::field_ext::FieldExt;
use crate::hashing::sha3_512;
use crate::mlkem::encoding::{
    PolyBytes, byte_decode, byte_decode_msg, byte_encode, byte_encode_msg, byte_encode_vec,
    compress_poly, decompress_poly, poly_rows, poly_rows_mut,
};
use crate::mlkem::ntt;
use crate::mlkem::params::{Eta, N, Params, Q, Q_N_PRIME, Q_R2_MOD_Q};
use crate::mlkem::sampling::{expand_a, sample_e1_row, sample_ntt, sample_re_y_e2, sample_se};
use crate::poly::Poly;
use crate::polyvec::PolyVec;
use crate::sb::{sb_add, sb_sub};

/// FIPS 203 encodes NTT-domain polynomials (t_hat, s_hat) in their
/// canonical form on the wire, but we store NTT-domain coefficients in
/// Montgomery form (for fast `mul_mont`). Strip Mont at every
/// byte-encode boundary and re-apply via `FieldExt::reduce` after every
/// byte-decode.
fn polyvec_from_mont<const LEN: usize, P: Personality + FieldExt<P>>(
    v: &PolyVec<u32, LEN>,
) -> PolyVec<u32, LEN> {
    let mut out = PolyVec::<u32, LEN>::zero();
    for i in 0..LEN {
        for j in 0..N {
            out.v[i].coeffs[j] = <P as FieldExt<P>>::into_raw(v.v[i].coeffs[j], Q, Q_N_PRIME);
        }
    }
    out
}

/// K-PKE.KeyGen (Alg 12), generic over personality `P`.
pub fn keygen_impl<const K: usize, P>(
    eta1: Eta,
    d: &[u8; 32],
    ek_out: &mut [u8],
    dk_out: &mut [u8],
) -> Result<(), EncodeError>
where
    P: Personality + FieldExt<P>,
{
    let (t_hat_slot, rho_slot) = ek_out
        .split_at_mut_checked(384 * K)
        .ok_or(EncodeError::BufferTooSmall)?;
    let rho_slot: &mut [u8; 32] = rho_slot
        .try_into()
        .map_err(|_| EncodeError::BufferTooSmall)?;
    let t_hat_rows = poly_rows_mut::<12, K>(t_hat_slot).ok_or(EncodeError::BufferTooSmall)?;
    let s_hat_rows = poly_rows_mut::<12, K>(dk_out).ok_or(EncodeError::BufferTooSmall)?;

    // sigma seeds CBD sampling and t_hat carries Mont-form secret-mixed
    // values during construction — all wrapped in Zeroizing.
    let g: Zeroizing<[u8; 64]> = Zeroizing::new(sha3_512(&[d, &[K as u8]]));
    let mut rho = [0u8; 32];
    let mut sigma = Zeroizing::new([0u8; 32]);
    let rho_src = g.get(..32).ok_or(EncodeError::BufferTooSmall)?;
    let sigma_src = g.get(32..).ok_or(EncodeError::BufferTooSmall)?;
    rho.copy_from_slice(rho_src);
    sigma.copy_from_slice(sigma_src);

    let a_hat = expand_a::<K>(&rho);
    // Sampled straight into Zeroizing slots, so no unwiped copy of the
    // secret is left on the stack; NTT then works on them in place.
    let mut s_hat: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
    let mut e_hat: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
    sample_se::<K>(&sigma, eta1, &mut s_hat, &mut e_hat);
    for i in 0..K {
        ntt::ntt::<P>(&mut s_hat.v[i]);
        ntt::ntt::<P>(&mut e_hat.v[i]);
    }

    let mut t_hat_raw = PolyVec::<u32, K>::zero();
    for i in 0..K {
        ntt::mul_ntt_acc::<K, P>(&mut t_hat_raw.v[i], &a_hat.rows[i].v, &s_hat.v);
        for k in 0..N {
            t_hat_raw.v[i].coeffs[k] = sb_add(t_hat_raw.v[i].coeffs[k], e_hat.v[i].coeffs[k], Q);
        }
    }
    let t_hat: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(t_hat_raw);

    let t_hat_canon: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(polyvec_from_mont::<K, P>(&t_hat));
    byte_encode_vec(&t_hat_canon, t_hat_rows);
    *rho_slot = rho;

    let s_hat_canon: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(polyvec_from_mont::<K, P>(&s_hat));
    byte_encode_vec(&s_hat_canon, s_hat_rows);
    Ok(())
}

/// K-PKE.Encrypt (Alg 13), generic over personality `P`.
pub fn encrypt_impl<const K: usize, const DU: usize, const DV: usize, P>(
    params: &Params<K, DU, DV>,
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
    ct_out: &mut [u8],
) -> Result<(), EncodeError>
where
    P: Personality + FieldExt<P>,
{
    let (t_hat_bytes, rho_src) = ek
        .split_at_checked(384 * K)
        .ok_or(EncodeError::BufferTooSmall)?;
    let rho: [u8; 32] = rho_src
        .try_into()
        .map_err(|_| EncodeError::BufferTooSmall)?;
    let t_hat_rows = poly_rows::<12, K>(t_hat_bytes).ok_or(EncodeError::BufferTooSmall)?;
    let (c1, c2) = ct_out
        .split_at_mut_checked(32 * DU * K)
        .ok_or(EncodeError::BufferTooSmall)?;
    let u_slots = poly_rows_mut::<DU, K>(c1).ok_or(EncodeError::BufferTooSmall)?;
    let [v_slot] = poly_rows_mut::<DV, 1>(c2).ok_or(EncodeError::BufferTooSmall)?;

    // y and e2 sampled up front; e1 is sampled on demand per u_row to avoid
    // holding K polys of e1 on the stack alongside y and a_row.
    let mut y: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
    let mut e2: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
    sample_re_y_e2::<K>(r, params.eta1, params.eta2, &mut y, &mut e2);
    for i in 0..K {
        ntt::ntt::<P>(&mut y.v[i]);
    }

    // Stream t_hat one column at a time to avoid materializing the full
    // K-poly PolyVec on the stack. Each t_hat[j] is decoded and immediately
    // multiplied into v_ntt, then discarded.
    let mut v_ntt: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
    for (t_hat_bytes, y_j) in t_hat_rows.iter().zip(&y.v) {
        let mut t_hat_j: Zeroizing<Poly<u32>> = Zeroizing::new(byte_decode(t_hat_bytes));
        for k in 0..N {
            t_hat_j.coeffs[k] =
                <P as FieldExt<P>>::reduce(t_hat_j.coeffs[k], Q, Q_N_PRIME, Q_R2_MOD_Q);
        }
        let prod: Zeroizing<Poly<u32>> = Zeroizing::new(ntt::mul_ntt::<P>(&t_hat_j, y_j));
        for k in 0..N {
            v_ntt.coeffs[k] = sb_add(v_ntt.coeffs[k], prod.coeffs[k], Q);
        }
    }
    // in-place: avoids a copy.
    ntt::inv_ntt::<P>(&mut v_ntt);
    // Scoped so its slot is free for the row loop below.
    let mu: Zeroizing<Poly<u32>> = {
        let m_poly: Zeroizing<Poly<u32>> = Zeroizing::new(byte_decode_msg(m));
        Zeroizing::new(decompress_poly(&m_poly, 1))
    };
    for k in 0..N {
        v_ntt.coeffs[k] = sb_add(sb_add(v_ntt.coeffs[k], e2.coeffs[k], Q), mu.coeffs[k], Q);
    }
    let v_buf = v_ntt;

    // u_row[i] = invNTT(sum_j A_hat[j][i] * y_hat[j]) + e1[i]
    for (i, u_slot) in u_slots.iter_mut().enumerate() {
        let mut a_row: PolyVec<u32, K> = PolyVec::zero();
        for j in 0..K {
            a_row.v[j] = sample_ntt(&rho, i as u8, j as u8);
        }
        let mut u_row: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
        ntt::mul_ntt_acc::<K, P>(&mut u_row, &a_row.v, &y.v);
        ntt::inv_ntt::<P>(&mut u_row);
        let mut e1_i: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
        sample_e1_row::<K>(r, i, params.eta2, &mut e1_i);
        for k in 0..N {
            u_row.coeffs[k] = sb_add(u_row.coeffs[k], e1_i.coeffs[k], Q);
        }
        byte_encode(&compress_poly(&u_row, DU), u_slot);
    }

    byte_encode(&compress_poly(&v_buf, DV), v_slot);
    Ok(())
}

/// FO re-encrypt + constant-time compare, without materializing the full ciphertext.
///
/// Identical computation to [`encrypt_impl`] for the `u` rows and `v` poly,
/// but instead of writing to a `ct_out` buffer each row is encoded into a
/// one-polynomial scratch buffer, XOR'd against the corresponding row of
/// `ct_ref`, and discarded. The accumulated `diff` byte is converted to a
/// CT-equality mask (0xFF = equal, 0x00 = different) and returned. This
/// avoids the 768–1568-byte `ct_prime` buffer that the caller would
/// otherwise need.
pub(crate) fn encrypt_compare_impl<const K: usize, const DU: usize, const DV: usize, P>(
    params: &Params<K, DU, DV>,
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
    ct_ref: &[u8],
) -> Result<u8, EncodeError>
where
    P: Personality + FieldExt<P>,
{
    let (t_hat_bytes, rho_src) = ek
        .split_at_checked(384 * K)
        .ok_or(EncodeError::BufferTooSmall)?;
    let rho: [u8; 32] = rho_src
        .try_into()
        .map_err(|_| EncodeError::BufferTooSmall)?;
    let t_hat_rows = poly_rows::<12, K>(t_hat_bytes).ok_or(EncodeError::BufferTooSmall)?;
    let (c1_ref, c2_ref) = ct_ref
        .split_at_checked(32 * DU * K)
        .ok_or(EncodeError::BufferTooSmall)?;
    let ct_u_rows = poly_rows::<DU, K>(c1_ref).ok_or(EncodeError::BufferTooSmall)?;
    let [ct_v] = poly_rows::<DV, 1>(c2_ref).ok_or(EncodeError::BufferTooSmall)?;

    let mut y: Zeroizing<PolyVec<u32, K>> = Zeroizing::new(PolyVec::zero());
    let mut e2: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
    sample_re_y_e2::<K>(r, params.eta1, params.eta2, &mut y, &mut e2);
    for i in 0..K {
        ntt::ntt::<P>(&mut y.v[i]);
    }

    let mut v_ntt: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
    for (t_hat_bytes, y_j) in t_hat_rows.iter().zip(&y.v) {
        let mut t_hat_j: Zeroizing<Poly<u32>> = Zeroizing::new(byte_decode(t_hat_bytes));
        for k in 0..N {
            t_hat_j.coeffs[k] =
                <P as FieldExt<P>>::reduce(t_hat_j.coeffs[k], Q, Q_N_PRIME, Q_R2_MOD_Q);
        }
        let prod: Zeroizing<Poly<u32>> = Zeroizing::new(ntt::mul_ntt::<P>(&t_hat_j, y_j));
        for k in 0..N {
            v_ntt.coeffs[k] = sb_add(v_ntt.coeffs[k], prod.coeffs[k], Q);
        }
    }
    ntt::inv_ntt::<P>(&mut v_ntt);
    // Scoped so its slot is free for the row loop below.
    let mu: Zeroizing<Poly<u32>> = {
        let m_poly: Zeroizing<Poly<u32>> = Zeroizing::new(byte_decode_msg(m));
        Zeroizing::new(decompress_poly(&m_poly, 1))
    };
    for k in 0..N {
        v_ntt.coeffs[k] = sb_add(sb_add(v_ntt.coeffs[k], e2.coeffs[k], Q), mu.coeffs[k], Q);
    }
    let v_buf = v_ntt;

    let mut diff = 0u8;
    for (i, ct_u) in ct_u_rows.iter().enumerate() {
        let mut a_row: PolyVec<u32, K> = PolyVec::zero();
        for j in 0..K {
            a_row.v[j] = sample_ntt(&rho, i as u8, j as u8);
        }
        let mut u_row: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
        ntt::mul_ntt_acc::<K, P>(&mut u_row, &a_row.v, &y.v);
        ntt::inv_ntt::<P>(&mut u_row);
        let mut e1_i: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
        sample_e1_row::<K>(r, i, params.eta2, &mut e1_i);
        for k in 0..N {
            u_row.coeffs[k] = sb_add(u_row.coeffs[k], e1_i.coeffs[k], Q);
        }
        let mut u_tmp: PolyBytes<DU> = [[0; DU]; 32];
        byte_encode(&compress_poly(&u_row, DU), &mut u_tmp);
        for (a, b) in u_tmp.as_flattened().iter().zip(ct_u.as_flattened()) {
            diff |= a ^ b;
        }
    }

    let mut v_tmp: PolyBytes<DV> = [[0; DV]; 32];
    byte_encode(&compress_poly(&v_buf, DV), &mut v_tmp);
    for (a, b) in v_tmp.as_flattened().iter().zip(ct_v.as_flattened()) {
        diff |= a ^ b;
    }

    // CT-equality mask: 0xFF if all bytes matched, 0x00 otherwise.
    let nonzero = (diff as u32).wrapping_sub(1) >> 31;
    Ok((nonzero as u8).wrapping_neg())
}

/// K-PKE.Decrypt (Alg 14), generic over personality `P`.
pub fn decrypt_impl<const K: usize, const DU: usize, const DV: usize, P>(
    dk: &[u8],
    ct: &[u8],
    m_out: &mut [u8; 32],
) -> Result<(), EncodeError>
where
    P: Personality + FieldExt<P>,
{
    let (c1, c2) = ct
        .split_at_checked(32 * DU * K)
        .ok_or(EncodeError::BufferTooSmall)?;
    let u_rows = poly_rows::<DU, K>(c1).ok_or(EncodeError::BufferTooSmall)?;
    let [v_bytes] = poly_rows::<DV, 1>(c2).ok_or(EncodeError::BufferTooSmall)?;
    let s_rows = poly_rows::<12, K>(dk).ok_or(EncodeError::BufferTooSmall)?;

    // DPA scalar blinding: scale s_row by r_mont before the dot product,
    // unblind the accumulator by r_inv_mont before inv_ntt. The
    // multiplier hardware never sees raw s.
    let (r_mont, r_inv_mont) = blinding::derive_pair::<P>(
        &[dk, ct, b"krabipqc/decaps-blind"],
        Q,
        Q_N_PRIME,
        Q_R2_MOD_Q,
    );

    let mut w_ntt: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
    for (u_bytes, s_bytes) in u_rows.iter().zip(s_rows) {
        let mut u_row = decompress_poly(&byte_decode(u_bytes), DU);
        ntt::ntt::<P>(&mut u_row);

        let s_row_canon: Zeroizing<Poly<u32>> = Zeroizing::new(byte_decode(s_bytes));
        let mut s_row: Zeroizing<Poly<u32>> = Zeroizing::new(Poly::zero());
        for k in 0..N {
            s_row.coeffs[k] =
                <P as FieldExt<P>>::reduce(s_row_canon.coeffs[k], Q, Q_N_PRIME, Q_R2_MOD_Q);
        }
        blinding::scale_mont::<P>(&mut s_row, r_mont, Q, Q_N_PRIME);

        let prod: Zeroizing<Poly<u32>> = Zeroizing::new(ntt::mul_ntt::<P>(&s_row, &u_row));
        for k in 0..N {
            w_ntt.coeffs[k] = sb_add(w_ntt.coeffs[k], prod.coeffs[k], Q);
        }
    }

    blinding::scale_mont::<P>(&mut w_ntt, r_inv_mont, Q, Q_N_PRIME);

    // reusing w_ntt in place.
    ntt::inv_ntt::<P>(&mut w_ntt);
    let v_prime = decompress_poly(&byte_decode(v_bytes), DV);
    for j in 0..N {
        w_ntt.coeffs[j] = sb_sub(v_prime.coeffs[j], w_ntt.coeffs[j], Q);
    }

    let m_poly: Zeroizing<Poly<u32>> = Zeroizing::new(compress_poly(&w_ntt, 1));
    byte_encode_msg(&m_poly, m_out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::params::ML_KEM_768;
    use const_num_traits::Nct;

    #[test]
    fn pke_roundtrip_768() {
        let d = [0x42u8; 32];
        let mut ek = vec![0u8; ML_KEM_768.ek_bytes];
        let mut dk = vec![0u8; 384 * 3];
        keygen_impl::<3, Nct>(ML_KEM_768.eta1, &d, &mut ek, &mut dk).unwrap();

        let m = [0xC3u8; 32];
        let r = [0x77u8; 32];
        let mut ct = vec![0u8; ML_KEM_768.ct_bytes];
        encrypt_impl::<3, 10, 4, Nct>(&ML_KEM_768, &ek, &m, &r, &mut ct).unwrap();

        let mut m_back = [0u8; 32];
        decrypt_impl::<3, 10, 4, Nct>(&dk, &ct, &mut m_back).unwrap();
        assert_eq!(m_back, m, "K-PKE roundtrip should recover the message");
    }
}
