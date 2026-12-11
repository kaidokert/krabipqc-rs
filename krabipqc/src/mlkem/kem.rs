//! ML-KEM (FIPS 203 §6.1-6.3): the IND-CCA-secure KEM built from K-PKE
//! via the Fujisaki-Okamoto transform.
//!
//! Internal API (`*_internal`) takes the random inputs as parameters
//! so the result is deterministic — what NIST ACVP tests. Keys and
//! ciphertexts arrive as typed [`layout`](crate::mlkem::layout) views,
//! so only the encapsulation-key modulus check can fail.

use const_num_traits::Personality;
use subtle::{Choice, ConditionallySelectable};
use zerocopy::IntoBytes;
use zeroize::Zeroizing;

use crate::encoding::EncodeError;
use crate::field_ext::FieldExt;
use crate::hashing::{sha3_256, sha3_512, shake256};
use crate::mlkem::encoding::ek_modulus_check;
use crate::mlkem::layout::{Ciphertext, DecapsKey, EncapsKey, Halves};
use crate::mlkem::params::{Eta, Params, SS_BYTES};
use crate::mlkem::pke;

/// ML-KEM.KeyGen_internal (Alg 16), generic over personality `P`.
pub(crate) fn keygen_internal_impl<const K: usize, P>(
    eta1: Eta,
    d: &[u8; 32],
    z: &[u8; 32],
    ek_out: &mut EncapsKey<K>,
    dk_out: &mut DecapsKey<K>,
) where
    P: Personality + FieldExt<P>,
{
    pke::keygen_impl::<K, P>(eta1, d, ek_out, &mut dk_out.s_hat);
    dk_out.ek.t_hat = ek_out.t_hat;
    dk_out.ek.rho = ek_out.rho;
    dk_out.h_ek = sha3_256(&[ek_out.as_bytes()]);
    dk_out.z = *z;
}

/// FIPS 203 §7.3 input checks on an imported `dk`: the embedded `ek`
/// passes the §7.2 modulus check and `H(ek)` matches the stored hash.
/// Both inputs are public, so neither comparison needs to be
/// constant-time.
pub(crate) fn dk_check<const K: usize>(dk: &DecapsKey<K>) -> bool {
    ek_modulus_check(&dk.ek.t_hat).is_ok() && sha3_256(&[dk.ek.as_bytes()]) == dk.h_ek
}

/// ML-KEM.Encaps_internal (Alg 17), generic over personality `P`.
/// Fails only if `ek` does not pass the FIPS 203 §7.2 modulus check.
pub(crate) fn encaps_internal_impl<const K: usize, const DU: usize, const DV: usize, P>(
    params: &Params<K, DU, DV>,
    ek: &EncapsKey<K>,
    m: &[u8; 32],
    ss_out: &mut [u8; SS_BYTES],
    ct_out: &mut Ciphertext<K, DU, DV>,
) -> Result<(), EncodeError>
where
    P: Personality + FieldExt<P>,
{
    ek_modulus_check(&ek.t_hat)?;
    encaps_checked_impl::<K, DU, DV, P>(params, ek, m, ss_out, ct_out);
    Ok(())
}

/// [`encaps_internal_impl`] for an `ek` that already passed the modulus
/// check: one from keygen, or one validated when it was imported.
pub(crate) fn encaps_checked_impl<const K: usize, const DU: usize, const DV: usize, P>(
    params: &Params<K, DU, DV>,
    ek: &EncapsKey<K>,
    m: &[u8; 32],
    ss_out: &mut [u8; SS_BYTES],
    ct_out: &mut Ciphertext<K, DU, DV>,
) where
    P: Personality + FieldExt<P>,
{
    let h_ek = sha3_256(&[ek.as_bytes()]);
    // (K, r) = G(m || H(ek)): both halves are secret, read in place from
    // g_out, which is wiped on return.
    let g_out = Zeroizing::new(sha3_512(&[m, &h_ek]));
    let Halves { a: k, b: r } = zerocopy::transmute_ref!(&*g_out);
    *ss_out = *k;

    pke::encrypt_impl::<K, DU, DV, P>(params, ek, m, r, ct_out);
}

/// ML-KEM.Decaps_internal (Alg 18), generic over personality `P`.
///
/// Final shared-secret selection between `K'` (success) and `K_bar`
/// (implicit reject) is constant-time regardless of `P`; only the
/// upstream NTT-domain arithmetic is what `P` selects.
pub(crate) fn decaps_internal_impl<const K: usize, const DU: usize, const DV: usize, P>(
    params: &Params<K, DU, DV>,
    dk: &DecapsKey<K>,
    ct: &Ciphertext<K, DU, DV>,
    ss_out: &mut [u8; SS_BYTES],
) where
    P: Personality + FieldExt<P>,
{
    // FO transient state below is secret-mixed; Zeroizing-wrapped so it
    // doesn't survive past decaps return.
    let mut m_prime = Zeroizing::new([0u8; 32]);
    pke::decrypt_impl::<K, DU, DV, P>(&dk.s_hat, ct, &mut m_prime);

    let g_out = Zeroizing::new(sha3_512(&[&*m_prime, &dk.h_ek]));
    let Halves {
        a: k_prime,
        b: r_prime,
    } = zerocopy::transmute_ref!(&*g_out);

    let mut k_bar = Zeroizing::new([0u8; 32]);
    shake256(&[&dk.z, ct.as_bytes()], &mut *k_bar);

    // FO re-encrypt and constant-time compare: encodes each u row and v into
    // a one-polynomial scratch buffer and XORs it against ct, accumulating a
    // single diff byte. Avoids buffering the full re-encrypted ciphertext
    // (up to 1568 bytes).
    let eq = pke::encrypt_compare_impl::<K, DU, DV, P>(params, &dk.ek, &m_prime, r_prime, ct);
    // Through `Choice`, which `subtle` keeps opaque to the optimizer. LLVM
    // saw that the bare 0x00/0xFF mask picks one of two buffers and loaded
    // from a secret-selected address instead of masking the bytes.
    let accept = Choice::from(eq & 1);
    for i in 0..32 {
        ss_out[i] = u8::conditional_select(&k_bar[i], &k_prime[i], accept);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlkem::params::{ML_KEM_512, ML_KEM_768, ML_KEM_1024};
    use const_num_traits::{Ct, Nct};
    use zerocopy::FromZeros;

    struct Keys<const K: usize> {
        ek: EncapsKey<K>,
        dk: DecapsKey<K>,
    }

    fn keygen<const K: usize, const DU: usize, const DV: usize, P>(
        params: &Params<K, DU, DV>,
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> Keys<K>
    where
        P: Personality + FieldExt<P>,
    {
        let mut keys = Keys {
            ek: EncapsKey::new_zeroed(),
            dk: DecapsKey::new_zeroed(),
        };
        keygen_internal_impl::<K, P>(params.eta1, d, z, &mut keys.ek, &mut keys.dk);
        keys
    }

    fn encaps<const K: usize, const DU: usize, const DV: usize, P>(
        params: &Params<K, DU, DV>,
        ek: &EncapsKey<K>,
        m: &[u8; 32],
    ) -> ([u8; SS_BYTES], Ciphertext<K, DU, DV>)
    where
        P: Personality + FieldExt<P>,
    {
        let mut ss = [0u8; SS_BYTES];
        let mut ct = Ciphertext::new_zeroed();
        encaps_internal_impl::<K, DU, DV, P>(params, ek, m, &mut ss, &mut ct).unwrap();
        (ss, ct)
    }

    fn decaps<const K: usize, const DU: usize, const DV: usize, P>(
        params: &Params<K, DU, DV>,
        dk: &DecapsKey<K>,
        ct: &Ciphertext<K, DU, DV>,
    ) -> [u8; SS_BYTES]
    where
        P: Personality + FieldExt<P>,
    {
        let mut ss = [0u8; SS_BYTES];
        decaps_internal_impl::<K, DU, DV, P>(params, dk, ct, &mut ss);
        ss
    }

    fn roundtrip<const K: usize, const DU: usize, const DV: usize>(params: &Params<K, DU, DV>) {
        let keys = keygen::<K, DU, DV, Nct>(params, &[0xAA; 32], &[0xBB; 32]);
        let (ss_enc, ct) = encaps::<K, DU, DV, Nct>(params, &keys.ek, &[0xC5; 32]);
        let ss_dec = decaps::<K, DU, DV, Nct>(params, &keys.dk, &ct);
        assert_eq!(ss_dec, ss_enc, "shared secret mismatch");
    }

    #[test]
    fn roundtrip_512() {
        roundtrip(&ML_KEM_512);
    }

    #[test]
    fn roundtrip_768() {
        roundtrip(&ML_KEM_768);
    }

    #[test]
    fn roundtrip_1024() {
        roundtrip(&ML_KEM_1024);
    }

    /// Load-bearing for routing the per-set facade through `Ct` without
    /// diverging on output bytes.
    fn cross_personality_equiv<const K: usize, const DU: usize, const DV: usize>(
        params: &Params<K, DU, DV>,
    ) {
        let (d, z) = ([0x5A; 32], [0xA5; 32]);
        let nct = keygen::<K, DU, DV, Nct>(params, &d, &z);
        let ct_keys = keygen::<K, DU, DV, Ct>(params, &d, &z);
        assert_eq!(
            nct.ek.as_bytes(),
            ct_keys.ek.as_bytes(),
            "ek Nct/Ct mismatch"
        );
        assert_eq!(
            nct.dk.as_bytes(),
            ct_keys.dk.as_bytes(),
            "dk Nct/Ct mismatch"
        );

        let m = [0x6C; 32];
        let (ss_enc_nct, ct_nct) = encaps::<K, DU, DV, Nct>(params, &nct.ek, &m);
        let (ss_enc_ct, ct_ct) = encaps::<K, DU, DV, Ct>(params, &ct_keys.ek, &m);
        assert_eq!(
            ct_nct.as_bytes(),
            ct_ct.as_bytes(),
            "ciphertext Nct/Ct mismatch"
        );
        assert_eq!(ss_enc_nct, ss_enc_ct, "encaps ss Nct/Ct mismatch");

        let ss_dec_nct = decaps::<K, DU, DV, Nct>(params, &nct.dk, &ct_nct);
        let ss_dec_ct = decaps::<K, DU, DV, Ct>(params, &ct_keys.dk, &ct_ct);
        assert_eq!(ss_dec_nct, ss_dec_ct, "decaps ss Nct/Ct mismatch");
        assert_eq!(ss_dec_nct, ss_enc_nct, "encaps/decaps disagree (Nct)");
    }

    #[test]
    fn cross_personality_equiv_512() {
        cross_personality_equiv(&ML_KEM_512);
    }

    #[test]
    fn cross_personality_equiv_768() {
        cross_personality_equiv(&ML_KEM_768);
    }

    #[test]
    fn cross_personality_equiv_1024() {
        cross_personality_equiv(&ML_KEM_1024);
    }

    /// FIPS 203 §7.2: an ek whose decoded t_hat has any coefficient ≥ q
    /// must be rejected by encaps. Forge one by setting the first
    /// 12-bit coefficient to 0xFFF (4095, well above q = 3329).
    #[test]
    fn encaps_rejects_non_canonical_ek() {
        let params = &ML_KEM_768;
        let mut keys = keygen::<3, 10, 4, Nct>(params, &[4; 32], &[5; 32]);
        let first = &mut keys.ek.t_hat[0][0];
        first[0] = 0xFF;
        first[1] = (first[1] & 0xF0) | 0x0F;

        let mut ss = [0u8; SS_BYTES];
        let mut ct = Ciphertext::new_zeroed();
        assert_eq!(
            encaps_internal_impl::<3, 10, 4, Nct>(params, &keys.ek, &[6; 32], &mut ss, &mut ct),
            Err(EncodeError::NotCanonical)
        );
    }

    #[test]
    fn decaps_rejects_corrupted_ct() {
        let params = &ML_KEM_768;
        let z = [2u8; 32];
        let keys = keygen::<3, 10, 4, Nct>(params, &[1; 32], &z);
        let (ss_enc, mut ct) = encaps::<3, 10, 4, Nct>(params, &keys.ek, &[3; 32]);

        // should yield the implicit-rejection key J(z || c), not the
        // original shared secret.
        ct.u[0][0][0] ^= 1;
        let ss_dec = decaps::<3, 10, 4, Nct>(params, &keys.dk, &ct);
        let mut k_bar = [0u8; SS_BYTES];
        shake256(&[&z, ct.as_bytes()], &mut k_bar);
        assert_eq!(ss_dec, k_bar);
        assert_ne!(ss_dec, ss_enc);
    }
}
