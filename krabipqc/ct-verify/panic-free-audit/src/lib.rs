//! Linker-DCE audit for the krabipqc ML-KEM decaps and ML-DSA keygen and
//! sign paths.
//!
//! Each `#[no_mangle] pub extern "C"` symbol exercises one operation the
//! way a deployed consumer would: a `Result` is handled with `if let Ok`
//! (a `match`, never a panicking `unwrap`), and outputs are observed
//! through `black_box`. After cross-building with the workspace release
//! profile, krabi-caliper asserts the archive contains no
//! `core::panicking` machinery — a reachable panic is both a DoS edge
//! and a timing oracle (the panic-formatting path's cost depends on the
//! values being formatted).

#![cfg_attr(feature = "panic-handler", no_std)]

#[cfg(feature = "neg-controls")]
mod neg_controls;

#[cfg(feature = "panic-handler")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

use core::hint::black_box;
use krabipqc::{
    KeyGenSeed, SigningRandomness, ml_dsa_44, ml_dsa_65, ml_dsa_87, ml_kem_512, ml_kem_768,
    ml_kem_1024,
};

/// Audit: ML-KEM-512 Decaps. Exercises the full `dk`-decoded decaps path.
///
/// # Safety
/// `dk_ptr` (1632 B), `ct_ptr` (768 B), `out_ptr` (32 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_decaps__512(
    dk_ptr: *const [u8; ml_kem_512::DK_BYTES],
    ct_ptr: *const [u8; ml_kem_512::CT_BYTES],
    out_ptr: *mut [u8; 32],
) {
    let dk = black_box(unsafe { *dk_ptr });
    let ct = black_box(unsafe { *ct_ptr });
    let ss = ml_kem_512::decaps(&dk, &ct);
    unsafe { *out_ptr = black_box(ss) }
}

/// Audit: ML-KEM-768 Decaps.
///
/// # Safety
/// `dk_ptr` (2400 B), `ct_ptr` (1088 B), `out_ptr` (32 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_decaps__768(
    dk_ptr: *const [u8; ml_kem_768::DK_BYTES],
    ct_ptr: *const [u8; ml_kem_768::CT_BYTES],
    out_ptr: *mut [u8; 32],
) {
    let dk = black_box(unsafe { *dk_ptr });
    let ct = black_box(unsafe { *ct_ptr });
    let ss = ml_kem_768::decaps(&dk, &ct);
    unsafe { *out_ptr = black_box(ss) }
}

/// Audit: ML-KEM-1024 Decaps.
///
/// # Safety
/// `dk_ptr` (3168 B), `ct_ptr` (1568 B), `out_ptr` (32 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_decaps__1024(
    dk_ptr: *const [u8; ml_kem_1024::DK_BYTES],
    ct_ptr: *const [u8; ml_kem_1024::CT_BYTES],
    out_ptr: *mut [u8; 32],
) {
    let dk = black_box(unsafe { *dk_ptr });
    let ct = black_box(unsafe { *ct_ptr });
    let ss = ml_kem_1024::decaps(&dk, &ct);
    unsafe { *out_ptr = black_box(ss) }
}

/// Audit: ML-DSA-44 KeyGen.
///
/// # Safety
/// `xi_ptr` (32 B) and `pk_ptr` / `sk_ptr` (`PK_BYTES` / `SK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_keygen__44(
    xi_ptr: *const [u8; 32],
    pk_ptr: *mut [u8; ml_dsa_44::PK_BYTES],
    sk_ptr: *mut [u8; ml_dsa_44::SK_BYTES],
) {
    let xi = black_box(unsafe { *xi_ptr });
    if let Ok((pk, sk)) = ml_dsa_44::keygen_from_seed(&KeyGenSeed(xi)) {
        unsafe {
            *pk_ptr = black_box(pk);
            *sk_ptr = black_box(sk);
        }
    }
}

/// Audit: ML-DSA-44 Sign over a 64-byte message with an empty context.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (64 B), `rnd_ptr` (32 B) and `sig_ptr`
/// (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    m_ptr: *const [u8; 64],
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_44::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { &*m_ptr });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_44::sign(sk, m, b"", &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-65 KeyGen.
///
/// # Safety
/// `xi_ptr` (32 B) and `pk_ptr` / `sk_ptr` (`PK_BYTES` / `SK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_keygen__65(
    xi_ptr: *const [u8; 32],
    pk_ptr: *mut [u8; ml_dsa_65::PK_BYTES],
    sk_ptr: *mut [u8; ml_dsa_65::SK_BYTES],
) {
    let xi = black_box(unsafe { *xi_ptr });
    if let Ok((pk, sk)) = ml_dsa_65::keygen_from_seed(&KeyGenSeed(xi)) {
        unsafe {
            *pk_ptr = black_box(pk);
            *sk_ptr = black_box(sk);
        }
    }
}

/// Audit: ML-DSA-65 Sign over a 64-byte message with an empty context.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (64 B), `rnd_ptr` (32 B) and `sig_ptr`
/// (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    m_ptr: *const [u8; 64],
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_65::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { &*m_ptr });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_65::sign(sk, m, b"", &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-87 KeyGen.
///
/// # Safety
/// `xi_ptr` (32 B) and `pk_ptr` / `sk_ptr` (`PK_BYTES` / `SK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_keygen__87(
    xi_ptr: *const [u8; 32],
    pk_ptr: *mut [u8; ml_dsa_87::PK_BYTES],
    sk_ptr: *mut [u8; ml_dsa_87::SK_BYTES],
) {
    let xi = black_box(unsafe { *xi_ptr });
    if let Ok((pk, sk)) = ml_dsa_87::keygen_from_seed(&KeyGenSeed(xi)) {
        unsafe {
            *pk_ptr = black_box(pk);
            *sk_ptr = black_box(sk);
        }
    }
}

/// Audit: ML-DSA-87 Sign over a 64-byte message with an empty context.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (64 B), `rnd_ptr` (32 B) and `sig_ptr`
/// (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    m_ptr: *const [u8; 64],
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_87::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { &*m_ptr });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_87::sign(sk, m, b"", &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}
