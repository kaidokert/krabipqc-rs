//! Audit entries for the RustCrypto ML-KEM traits and RustCrypto ML-DSA
//! signing.

use core::hint::black_box;
use kem::common::array::Array;
use kem::{Decapsulate, Decapsulator, Encapsulate, Generate, KeyExport, TryKeyInit};
use krabipqc::{Dk, Ek, MlDsa44, MlDsa65, MlDsa87, MlDsaSignature, MlDsaSigner, MlDsaVerifier};
use krabipqc::{MlKem512, MlKem768, MlKem1024, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use krabipqc::{ml_kem_512, ml_kem_768, ml_kem_1024};
use signature::{Keypair, RandomizedSigner};

use crate::{InfallibleRng, OpaqueRng};

/// Audit: ML-KEM-512 KeyGen through the RustCrypto `Generate` API, reading
/// the encapsulation key back out.
#[no_mangle]
pub extern "C" fn audit__mlkem_rustcrypto_generate__512() {
    if let Ok(dk) = Dk::<MlKem512>::try_generate_from_rng(&mut OpaqueRng) {
        black_box(dk.encapsulation_key());
    }
}

/// Audit: ML-KEM-512 `Ek` import, export and Encaps through the RustCrypto
/// `TryKeyInit`, `KeyExport` and `Encapsulate` APIs.
///
/// # Safety
/// `ek_ptr` (`ek_len` B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rustcrypto_encaps__512(ek_ptr: *const u8, ek_len: usize) {
    let ek = black_box(unsafe { core::slice::from_raw_parts(ek_ptr, ek_len) });
    if let Ok(ek) = Ek::<MlKem512>::new_from_slice(ek) {
        black_box(ek.to_bytes());
        black_box(ek.encapsulate_with_rng(&mut InfallibleRng));
    }
}

/// Audit: ML-KEM-512 `Dk` import and Decaps through the RustCrypto
/// `TryKeyInit` and `Decapsulate` APIs.
///
/// # Safety
/// `dk_ptr` (`dk_len` B) and `ct_ptr` (`CT_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rustcrypto_decaps__512(
    dk_ptr: *const u8,
    dk_len: usize,
    ct_ptr: *const [u8; ml_kem_512::CT_BYTES],
) {
    let dk = black_box(unsafe { core::slice::from_raw_parts(dk_ptr, dk_len) });
    let ct = Array::from(black_box(unsafe { *ct_ptr }));
    if let Ok(dk) = Dk::<MlKem512>::new_from_slice(dk) {
        black_box(dk.decapsulate(&ct));
    }
}

/// Audit: ML-KEM-768 KeyGen through the RustCrypto `Generate` API, reading
/// the encapsulation key back out.
#[no_mangle]
pub extern "C" fn audit__mlkem_rustcrypto_generate__768() {
    if let Ok(dk) = Dk::<MlKem768>::try_generate_from_rng(&mut OpaqueRng) {
        black_box(dk.encapsulation_key());
    }
}

/// Audit: ML-KEM-768 `Ek` import, export and Encaps through the RustCrypto
/// `TryKeyInit`, `KeyExport` and `Encapsulate` APIs.
///
/// # Safety
/// `ek_ptr` (`ek_len` B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rustcrypto_encaps__768(ek_ptr: *const u8, ek_len: usize) {
    let ek = black_box(unsafe { core::slice::from_raw_parts(ek_ptr, ek_len) });
    if let Ok(ek) = Ek::<MlKem768>::new_from_slice(ek) {
        black_box(ek.to_bytes());
        black_box(ek.encapsulate_with_rng(&mut InfallibleRng));
    }
}

/// Audit: ML-KEM-768 `Dk` import and Decaps through the RustCrypto
/// `TryKeyInit` and `Decapsulate` APIs.
///
/// # Safety
/// `dk_ptr` (`dk_len` B) and `ct_ptr` (`CT_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rustcrypto_decaps__768(
    dk_ptr: *const u8,
    dk_len: usize,
    ct_ptr: *const [u8; ml_kem_768::CT_BYTES],
) {
    let dk = black_box(unsafe { core::slice::from_raw_parts(dk_ptr, dk_len) });
    let ct = Array::from(black_box(unsafe { *ct_ptr }));
    if let Ok(dk) = Dk::<MlKem768>::new_from_slice(dk) {
        black_box(dk.decapsulate(&ct));
    }
}

/// Audit: ML-KEM-1024 KeyGen through the RustCrypto `Generate` API, reading
/// the encapsulation key back out.
#[no_mangle]
pub extern "C" fn audit__mlkem_rustcrypto_generate__1024() {
    if let Ok(dk) = Dk::<MlKem1024>::try_generate_from_rng(&mut OpaqueRng) {
        black_box(dk.encapsulation_key());
    }
}

/// Audit: ML-KEM-1024 `Ek` import, export and Encaps through the RustCrypto
/// `TryKeyInit`, `KeyExport` and `Encapsulate` APIs.
///
/// # Safety
/// `ek_ptr` (`ek_len` B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rustcrypto_encaps__1024(ek_ptr: *const u8, ek_len: usize) {
    let ek = black_box(unsafe { core::slice::from_raw_parts(ek_ptr, ek_len) });
    if let Ok(ek) = Ek::<MlKem1024>::new_from_slice(ek) {
        black_box(ek.to_bytes());
        black_box(ek.encapsulate_with_rng(&mut InfallibleRng));
    }
}

/// Audit: ML-KEM-1024 `Dk` import and Decaps through the RustCrypto
/// `TryKeyInit` and `Decapsulate` APIs.
///
/// # Safety
/// `dk_ptr` (`dk_len` B) and `ct_ptr` (`CT_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rustcrypto_decaps__1024(
    dk_ptr: *const u8,
    dk_len: usize,
    ct_ptr: *const [u8; ml_kem_1024::CT_BYTES],
) {
    let dk = black_box(unsafe { core::slice::from_raw_parts(dk_ptr, dk_len) });
    let ct = Array::from(black_box(unsafe { *ct_ptr }));
    if let Ok(dk) = Dk::<MlKem1024>::new_from_slice(dk) {
        black_box(dk.decapsulate(&ct));
    }
}

/// Audit: ML-DSA-44 Sign through the RustCrypto `RandomizedSigner` API,
/// with a runtime message length, plus the signer's verifying key export
/// and the signature conversions.
///
/// # Safety
/// `sk_ptr` / `pk_ptr` / `sig_ptr` (`SK_BYTES` / `PK_BYTES` / `SIG_BYTES`)
/// and `m_ptr` (`m_len` B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rustcrypto_sign__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    pk_ptr: *const [u8; ml_dsa_44::PK_BYTES],
    sig_ptr: *const [u8; ml_dsa_44::SIG_BYTES],
    m_ptr: *const u8,
    m_len: usize,
) {
    let sk = Array::from(black_box(unsafe { *sk_ptr }));
    let pk = Array::from(black_box(unsafe { *pk_ptr }));
    let m = black_box(unsafe { core::slice::from_raw_parts(m_ptr, m_len) });
    let signer = MlDsaSigner::<MlDsa44>::from_keypair(&sk, &pk);
    let vk: MlDsaVerifier<MlDsa44> = signer.verifying_key();
    black_box(vk.to_bytes());
    if let Ok(sig) = signer.try_sign_with_rng(&mut OpaqueRng, m) {
        black_box(sig.as_ref());
    }
    let sig = MlDsaSignature::<MlDsa44>::from(Array::from(black_box(unsafe { *sig_ptr })));
    black_box(&sig);
}

/// Audit: ML-DSA-65 Sign through the RustCrypto `RandomizedSigner` API,
/// with a runtime message length, plus the signer's verifying key export
/// and the signature conversions.
///
/// # Safety
/// `sk_ptr` / `pk_ptr` / `sig_ptr` (`SK_BYTES` / `PK_BYTES` / `SIG_BYTES`)
/// and `m_ptr` (`m_len` B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rustcrypto_sign__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    pk_ptr: *const [u8; ml_dsa_65::PK_BYTES],
    sig_ptr: *const [u8; ml_dsa_65::SIG_BYTES],
    m_ptr: *const u8,
    m_len: usize,
) {
    let sk = Array::from(black_box(unsafe { *sk_ptr }));
    let pk = Array::from(black_box(unsafe { *pk_ptr }));
    let m = black_box(unsafe { core::slice::from_raw_parts(m_ptr, m_len) });
    let signer = MlDsaSigner::<MlDsa65>::from_keypair(&sk, &pk);
    let vk: MlDsaVerifier<MlDsa65> = signer.verifying_key();
    black_box(vk.to_bytes());
    if let Ok(sig) = signer.try_sign_with_rng(&mut OpaqueRng, m) {
        black_box(sig.as_ref());
    }
    let sig = MlDsaSignature::<MlDsa65>::from(Array::from(black_box(unsafe { *sig_ptr })));
    black_box(&sig);
}

/// Audit: ML-DSA-87 Sign through the RustCrypto `RandomizedSigner` API,
/// with a runtime message length, plus the signer's verifying key export
/// and the signature conversions.
///
/// # Safety
/// `sk_ptr` / `pk_ptr` / `sig_ptr` (`SK_BYTES` / `PK_BYTES` / `SIG_BYTES`)
/// and `m_ptr` (`m_len` B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rustcrypto_sign__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    pk_ptr: *const [u8; ml_dsa_87::PK_BYTES],
    sig_ptr: *const [u8; ml_dsa_87::SIG_BYTES],
    m_ptr: *const u8,
    m_len: usize,
) {
    let sk = Array::from(black_box(unsafe { *sk_ptr }));
    let pk = Array::from(black_box(unsafe { *pk_ptr }));
    let m = black_box(unsafe { core::slice::from_raw_parts(m_ptr, m_len) });
    let signer = MlDsaSigner::<MlDsa87>::from_keypair(&sk, &pk);
    let vk: MlDsaVerifier<MlDsa87> = signer.verifying_key();
    black_box(vk.to_bytes());
    if let Ok(sig) = signer.try_sign_with_rng(&mut OpaqueRng, m) {
        black_box(sig.as_ref());
    }
    let sig = MlDsaSignature::<MlDsa87>::from(Array::from(black_box(unsafe { *sig_ptr })));
    black_box(&sig);
}
