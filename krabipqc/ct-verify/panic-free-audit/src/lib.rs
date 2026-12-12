//! Linker-DCE audit for every public krabipqc entry point: the per-set
//! ML-KEM and ML-DSA facade functions (seeded, RNG-driven and `acvp`),
//! `PreHash`, and the RustCrypto trait impls on the key and signature
//! types. `coverage` fails the host test run when a public function has no
//! audit entry.
//!
//! Each `#[no_mangle] pub extern "C"` symbol exercises one operation the
//! way a deployed consumer would: a `Result` is handled with `if let Ok`
//! (a `match`, never a panicking `unwrap`), and outputs are observed
//! through `black_box`. After cross-building with the workspace release
//! profile, krabi-caliper asserts the archive contains no
//! `core::panicking` machinery — a reachable panic is both a DoS edge
//! and a timing oracle (the panic-formatting path's cost depends on the
//! values being formatted).
//!
//! The result covers krabipqc's own code only. The audit is built with
//! `--cfg krabipqc_stub_hashing`, which replaces SHA3/SHAKE with
//! zero-filling stubs: at opt-level "z" the sha3, shake, sponge-cursor
//! and keccak crates keep panic sites that inline into krabipqc's hashing
//! wrappers, so a build with real hashing does contain panic machinery.
//! Built without that cfg, this crate audits the real hashing and fails
//! at "z".

#![cfg_attr(feature = "panic-handler", no_std)]

#[cfg(test)]
mod coverage;
mod facade;
#[cfg(feature = "neg-controls")]
mod neg_controls;
mod rustcrypto;

#[cfg(feature = "panic-handler")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

use core::hint::black_box;
use core::slice;
use kem::{Generate, KeyInit};
use krabipqc::{
    KeyGenSeed, MlDsa44, MlDsa65, MlDsa87, MlDsaSignature, MlDsaSigner, MlDsaVerifier, PreHash,
    SigningRandomness, ml_dsa_44, ml_dsa_65, ml_dsa_87, ml_kem_512, ml_kem_768, ml_kem_1024,
};
use signature::Verifier;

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

/// Audit: ML-KEM-512 KeyGen.
///
/// # Safety
/// `d_ptr`, `z_ptr` (32 B), `ek_ptr` (800 B) and `dk_ptr` (1632 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_keygen__512(
    d_ptr: *const [u8; 32],
    z_ptr: *const [u8; 32],
    ek_ptr: *mut [u8; ml_kem_512::EK_BYTES],
    dk_ptr: *mut [u8; ml_kem_512::DK_BYTES],
) {
    let (ek, dk) =
        ml_kem_512::keygen_from_seed(black_box(unsafe { &*d_ptr }), black_box(unsafe { &*z_ptr }));
    unsafe {
        *ek_ptr = black_box(ek);
        *dk_ptr = black_box(dk);
    }
}

/// Audit: ML-KEM-512 Encaps.
///
/// # Safety
/// `ek_ptr` (800 B), `m_ptr` (32 B), `ss_ptr` (32 B) and `ct_ptr` (768 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_encaps__512(
    ek_ptr: *const [u8; ml_kem_512::EK_BYTES],
    m_ptr: *const [u8; 32],
    ss_ptr: *mut [u8; 32],
    ct_ptr: *mut [u8; ml_kem_512::CT_BYTES],
) {
    let ek = black_box(unsafe { &*ek_ptr });
    if let Ok((ss, ct)) = ml_kem_512::encaps_from_seed(ek, black_box(unsafe { &*m_ptr })) {
        unsafe {
            *ss_ptr = black_box(ss);
            *ct_ptr = black_box(ct);
        }
    }
}

/// Audit: ML-KEM-768 KeyGen.
///
/// # Safety
/// `d_ptr`, `z_ptr` (32 B), `ek_ptr` (1184 B) and `dk_ptr` (2400 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_keygen__768(
    d_ptr: *const [u8; 32],
    z_ptr: *const [u8; 32],
    ek_ptr: *mut [u8; ml_kem_768::EK_BYTES],
    dk_ptr: *mut [u8; ml_kem_768::DK_BYTES],
) {
    let (ek, dk) =
        ml_kem_768::keygen_from_seed(black_box(unsafe { &*d_ptr }), black_box(unsafe { &*z_ptr }));
    unsafe {
        *ek_ptr = black_box(ek);
        *dk_ptr = black_box(dk);
    }
}

/// Audit: ML-KEM-768 Encaps.
///
/// # Safety
/// `ek_ptr` (1184 B), `m_ptr` (32 B), `ss_ptr` (32 B) and `ct_ptr` (1088 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_encaps__768(
    ek_ptr: *const [u8; ml_kem_768::EK_BYTES],
    m_ptr: *const [u8; 32],
    ss_ptr: *mut [u8; 32],
    ct_ptr: *mut [u8; ml_kem_768::CT_BYTES],
) {
    let ek = black_box(unsafe { &*ek_ptr });
    if let Ok((ss, ct)) = ml_kem_768::encaps_from_seed(ek, black_box(unsafe { &*m_ptr })) {
        unsafe {
            *ss_ptr = black_box(ss);
            *ct_ptr = black_box(ct);
        }
    }
}

/// Audit: ML-KEM-1024 KeyGen.
///
/// # Safety
/// `d_ptr`, `z_ptr` (32 B), `ek_ptr` (1568 B) and `dk_ptr` (3168 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_keygen__1024(
    d_ptr: *const [u8; 32],
    z_ptr: *const [u8; 32],
    ek_ptr: *mut [u8; ml_kem_1024::EK_BYTES],
    dk_ptr: *mut [u8; ml_kem_1024::DK_BYTES],
) {
    let (ek, dk) =
        ml_kem_1024::keygen_from_seed(black_box(unsafe { &*d_ptr }), black_box(unsafe { &*z_ptr }));
    unsafe {
        *ek_ptr = black_box(ek);
        *dk_ptr = black_box(dk);
    }
}

/// Audit: ML-KEM-1024 Encaps.
///
/// # Safety
/// `ek_ptr` (1568 B), `m_ptr` (32 B), `ss_ptr` (32 B) and `ct_ptr` (1568 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_encaps__1024(
    ek_ptr: *const [u8; ml_kem_1024::EK_BYTES],
    m_ptr: *const [u8; 32],
    ss_ptr: *mut [u8; 32],
    ct_ptr: *mut [u8; ml_kem_1024::CT_BYTES],
) {
    let ek = black_box(unsafe { &*ek_ptr });
    if let Ok((ss, ct)) = ml_kem_1024::encaps_from_seed(ek, black_box(unsafe { &*m_ptr })) {
        unsafe {
            *ss_ptr = black_box(ss);
            *ct_ptr = black_box(ct);
        }
    }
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
    let (pk, sk) = ml_dsa_44::keygen_from_seed(&KeyGenSeed(xi));
    unsafe {
        *pk_ptr = black_box(pk);
        *sk_ptr = black_box(sk);
    }
}

/// Audit: ML-DSA-44 Sign. Message and context lengths are runtime values,
/// so the context-length check and `M'` assembly are not folded away.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B),
/// `rnd_ptr` (32 B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_44::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_44::sign(sk, m, ctx, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-44 HashML-DSA Sign through `PreHash::new`, with runtime
/// digest and context lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B), `rnd_ptr` (32 B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_sign__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_44::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    if let Ok(sig) = ml_dsa_44::hash_sign(sk, ph, ctx, &SigningRandomness(rnd)) {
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
    let (pk, sk) = ml_dsa_65::keygen_from_seed(&KeyGenSeed(xi));
    unsafe {
        *pk_ptr = black_box(pk);
        *sk_ptr = black_box(sk);
    }
}

/// Audit: ML-DSA-65 Sign. Message and context lengths are runtime values,
/// so the context-length check and `M'` assembly are not folded away.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B),
/// `rnd_ptr` (32 B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_65::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_65::sign(sk, m, ctx, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-65 HashML-DSA Sign through `PreHash::new`, with runtime
/// digest and context lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B), `rnd_ptr` (32 B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_sign__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_65::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    if let Ok(sig) = ml_dsa_65::hash_sign(sk, ph, ctx, &SigningRandomness(rnd)) {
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
    let (pk, sk) = ml_dsa_87::keygen_from_seed(&KeyGenSeed(xi));
    unsafe {
        *pk_ptr = black_box(pk);
        *sk_ptr = black_box(sk);
    }
}

/// Audit: ML-DSA-87 Sign. Message and context lengths are runtime values,
/// so the context-length check and `M'` assembly are not folded away.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B),
/// `rnd_ptr` (32 B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_87::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_87::sign(sk, m, ctx, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-87 HashML-DSA Sign through `PreHash::new`, with runtime
/// digest and context lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B), `rnd_ptr` (32 B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_sign__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_87::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    if let Ok(sig) = ml_dsa_87::hash_sign(sk, ph, ctx, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-44 Verify, with runtime message and context lengths.
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B),
/// `sig_ptr` (`SIG_BYTES`) and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_verify__44(
    pk_ptr: *const [u8; ml_dsa_44::PK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const [u8; ml_dsa_44::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ok = ml_dsa_44::verify(pk, m, ctx, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-65 Verify, with runtime message and context lengths.
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B),
/// `sig_ptr` (`SIG_BYTES`) and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_verify__65(
    pk_ptr: *const [u8; ml_dsa_65::PK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const [u8; ml_dsa_65::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ok = ml_dsa_65::verify(pk, m, ctx, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-87 Verify, with runtime message and context lengths.
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B),
/// `sig_ptr` (`SIG_BYTES`) and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_verify__87(
    pk_ptr: *const [u8; ml_dsa_87::PK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const [u8; ml_dsa_87::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ok = ml_dsa_87::verify(pk, m, ctx, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-44 HashML-DSA Verify through `PreHash::new`, with runtime
/// digest and context lengths.
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B), `sig_ptr` (`SIG_BYTES`) and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_verify__44(
    pk_ptr: *const [u8; ml_dsa_44::PK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const [u8; ml_dsa_44::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    let ok = ml_dsa_44::hash_verify(pk, ph, ctx, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-44 Verify through the RustCrypto `Verifier` API, with
/// runtime key, signature and message lengths.
///
/// # Safety
/// `pk_ptr` (`pk_len` B), `m_ptr` (`m_len` B), `sig_ptr` (`sig_len` B)
/// and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rustcrypto_verify__44(
    pk_ptr: *const u8,
    pk_len: usize,
    m_ptr: *const u8,
    m_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { slice::from_raw_parts(pk_ptr, pk_len) });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let sig = black_box(unsafe { slice::from_raw_parts(sig_ptr, sig_len) });
    let ok = match (
        MlDsaVerifier::<MlDsa44>::new_from_slice(pk),
        MlDsaSignature::<MlDsa44>::try_from(sig),
    ) {
        (Ok(vk), Ok(sig)) => vk.verify(m, &sig).is_ok(),
        _ => false,
    };
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-65 HashML-DSA Verify through `PreHash::new`, with runtime
/// digest and context lengths.
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B), `sig_ptr` (`SIG_BYTES`) and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_verify__65(
    pk_ptr: *const [u8; ml_dsa_65::PK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const [u8; ml_dsa_65::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    let ok = ml_dsa_65::hash_verify(pk, ph, ctx, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-65 Verify through the RustCrypto `Verifier` API, with
/// runtime key, signature and message lengths.
///
/// # Safety
/// `pk_ptr` (`pk_len` B), `m_ptr` (`m_len` B), `sig_ptr` (`sig_len` B)
/// and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rustcrypto_verify__65(
    pk_ptr: *const u8,
    pk_len: usize,
    m_ptr: *const u8,
    m_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { slice::from_raw_parts(pk_ptr, pk_len) });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let sig = black_box(unsafe { slice::from_raw_parts(sig_ptr, sig_len) });
    let ok = match (
        MlDsaVerifier::<MlDsa65>::new_from_slice(pk),
        MlDsaSignature::<MlDsa65>::try_from(sig),
    ) {
        (Ok(vk), Ok(sig)) => vk.verify(m, &sig).is_ok(),
        _ => false,
    };
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-87 HashML-DSA Verify through `PreHash::new`, with runtime
/// digest and context lengths.
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B), `sig_ptr` (`SIG_BYTES`) and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_verify__87(
    pk_ptr: *const [u8; ml_dsa_87::PK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const [u8; ml_dsa_87::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    let ok = ml_dsa_87::hash_verify(pk, ph, ctx, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: ML-DSA-87 Verify through the RustCrypto `Verifier` API, with
/// runtime key, signature and message lengths.
///
/// # Safety
/// `pk_ptr` (`pk_len` B), `m_ptr` (`m_len` B), `sig_ptr` (`sig_len` B)
/// and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rustcrypto_verify__87(
    pk_ptr: *const u8,
    pk_len: usize,
    m_ptr: *const u8,
    m_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { slice::from_raw_parts(pk_ptr, pk_len) });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let sig = black_box(unsafe { slice::from_raw_parts(sig_ptr, sig_len) });
    let ok = match (
        MlDsaVerifier::<MlDsa87>::new_from_slice(pk),
        MlDsaSignature::<MlDsa87>::try_from(sig),
    ) {
        (Ok(vk), Ok(sig)) => vk.verify(m, &sig).is_ok(),
        _ => false,
    };
    unsafe { *ok_ptr = black_box(ok) }
}

/// RNG for the RNG-driven entries. Its output and its success both
/// pass through `black_box`, so no entry is specialised to a known seed
/// and the error path stays reachable.
struct OpaqueRng;

impl rand_core::TryRng for OpaqueRng {
    type Error = core::fmt::Error;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(0);
        black_box(dst);
        if black_box(true) {
            Ok(())
        } else {
            Err(core::fmt::Error)
        }
    }
}

impl rand_core::TryCryptoRng for OpaqueRng {}

/// RNG for the RustCrypto `Encapsulate` entries, whose `CryptoRng` bound
/// rules out a fallible RNG. Its output passes through `black_box`.
struct InfallibleRng;

impl rand_core::TryRng for InfallibleRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(black_box(0))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(black_box(0))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        dst.fill(0);
        black_box(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for InfallibleRng {}

/// Audit: RNG-driven ML-DSA-44 KeyGen.
///
/// # Safety
/// `pk_ptr` / `sk_ptr` (`PK_BYTES` / `SK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rng_keygen__44(
    pk_ptr: *mut [u8; ml_dsa_44::PK_BYTES],
    sk_ptr: *mut [u8; ml_dsa_44::SK_BYTES],
) {
    if let Ok((pk, sk)) = ml_dsa_44::keygen(&mut OpaqueRng) {
        unsafe {
            *pk_ptr = black_box(pk);
            *sk_ptr = black_box(sk);
        }
    }
}

/// Audit: RNG-driven ML-DSA-65 KeyGen.
///
/// # Safety
/// `pk_ptr` / `sk_ptr` (`PK_BYTES` / `SK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rng_keygen__65(
    pk_ptr: *mut [u8; ml_dsa_65::PK_BYTES],
    sk_ptr: *mut [u8; ml_dsa_65::SK_BYTES],
) {
    if let Ok((pk, sk)) = ml_dsa_65::keygen(&mut OpaqueRng) {
        unsafe {
            *pk_ptr = black_box(pk);
            *sk_ptr = black_box(sk);
        }
    }
}

/// Audit: RNG-driven ML-DSA-87 KeyGen.
///
/// # Safety
/// `pk_ptr` / `sk_ptr` (`PK_BYTES` / `SK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_rng_keygen__87(
    pk_ptr: *mut [u8; ml_dsa_87::PK_BYTES],
    sk_ptr: *mut [u8; ml_dsa_87::SK_BYTES],
) {
    if let Ok((pk, sk)) = ml_dsa_87::keygen(&mut OpaqueRng) {
        unsafe {
            *pk_ptr = black_box(pk);
            *sk_ptr = black_box(sk);
        }
    }
}

/// Audit: ML-DSA-44 KeyGen through the RustCrypto `Generate` API.
#[no_mangle]
pub extern "C" fn audit__mldsa_rustcrypto_keygen__44() {
    if let Ok(signer) = MlDsaSigner::<MlDsa44>::try_generate_from_rng(&mut OpaqueRng) {
        black_box(&signer);
    }
}

/// Audit: ML-DSA-65 KeyGen through the RustCrypto `Generate` API.
#[no_mangle]
pub extern "C" fn audit__mldsa_rustcrypto_keygen__65() {
    if let Ok(signer) = MlDsaSigner::<MlDsa65>::try_generate_from_rng(&mut OpaqueRng) {
        black_box(&signer);
    }
}

/// Audit: ML-DSA-87 KeyGen through the RustCrypto `Generate` API.
#[no_mangle]
pub extern "C" fn audit__mldsa_rustcrypto_keygen__87() {
    if let Ok(signer) = MlDsaSigner::<MlDsa87>::try_generate_from_rng(&mut OpaqueRng) {
        black_box(&signer);
    }
}
