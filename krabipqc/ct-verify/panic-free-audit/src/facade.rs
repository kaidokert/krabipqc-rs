//! Audit entries for the RNG-driven, `acvp` and `PreHash` facade functions.

use core::hint::black_box;
use core::slice;
use krabipqc::{PreHash, SigningRandomness, ml_dsa_44, ml_dsa_65, ml_dsa_87};
use krabipqc::{ml_kem_512, ml_kem_768, ml_kem_1024};

use crate::OpaqueRng;

/// Audit: RNG-driven ML-KEM-512 KeyGen.
///
/// # Safety
/// `ek_ptr` / `dk_ptr` (`EK_BYTES` / `DK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rng_keygen__512(
    ek_ptr: *mut [u8; ml_kem_512::EK_BYTES],
    dk_ptr: *mut [u8; ml_kem_512::DK_BYTES],
) {
    if let Ok((ek, dk)) = ml_kem_512::keygen(&mut OpaqueRng) {
        unsafe {
            *ek_ptr = black_box(ek);
            *dk_ptr = black_box(dk);
        }
    }
}

/// Audit: RNG-driven ML-KEM-512 Encaps.
///
/// # Safety
/// `ek_ptr` (`EK_BYTES`), `ss_ptr` (32 B) and `ct_ptr` (`CT_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rng_encaps__512(
    ek_ptr: *const [u8; ml_kem_512::EK_BYTES],
    ss_ptr: *mut [u8; ml_kem_512::SHARED_SECRET_BYTES],
    ct_ptr: *mut [u8; ml_kem_512::CT_BYTES],
) {
    let ek = black_box(unsafe { &*ek_ptr });
    if let Ok((ss, ct)) = ml_kem_512::encaps(ek, &mut OpaqueRng) {
        unsafe {
            *ss_ptr = black_box(ss);
            *ct_ptr = black_box(ct);
        }
    }
}

/// Audit: RNG-driven ML-KEM-768 KeyGen.
///
/// # Safety
/// `ek_ptr` / `dk_ptr` (`EK_BYTES` / `DK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rng_keygen__768(
    ek_ptr: *mut [u8; ml_kem_768::EK_BYTES],
    dk_ptr: *mut [u8; ml_kem_768::DK_BYTES],
) {
    if let Ok((ek, dk)) = ml_kem_768::keygen(&mut OpaqueRng) {
        unsafe {
            *ek_ptr = black_box(ek);
            *dk_ptr = black_box(dk);
        }
    }
}

/// Audit: RNG-driven ML-KEM-768 Encaps.
///
/// # Safety
/// `ek_ptr` (`EK_BYTES`), `ss_ptr` (32 B) and `ct_ptr` (`CT_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rng_encaps__768(
    ek_ptr: *const [u8; ml_kem_768::EK_BYTES],
    ss_ptr: *mut [u8; ml_kem_768::SHARED_SECRET_BYTES],
    ct_ptr: *mut [u8; ml_kem_768::CT_BYTES],
) {
    let ek = black_box(unsafe { &*ek_ptr });
    if let Ok((ss, ct)) = ml_kem_768::encaps(ek, &mut OpaqueRng) {
        unsafe {
            *ss_ptr = black_box(ss);
            *ct_ptr = black_box(ct);
        }
    }
}

/// Audit: RNG-driven ML-KEM-1024 KeyGen.
///
/// # Safety
/// `ek_ptr` / `dk_ptr` (`EK_BYTES` / `DK_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rng_keygen__1024(
    ek_ptr: *mut [u8; ml_kem_1024::EK_BYTES],
    dk_ptr: *mut [u8; ml_kem_1024::DK_BYTES],
) {
    if let Ok((ek, dk)) = ml_kem_1024::keygen(&mut OpaqueRng) {
        unsafe {
            *ek_ptr = black_box(ek);
            *dk_ptr = black_box(dk);
        }
    }
}

/// Audit: RNG-driven ML-KEM-1024 Encaps.
///
/// # Safety
/// `ek_ptr` (`EK_BYTES`), `ss_ptr` (32 B) and `ct_ptr` (`CT_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mlkem_rng_encaps__1024(
    ek_ptr: *const [u8; ml_kem_1024::EK_BYTES],
    ss_ptr: *mut [u8; ml_kem_1024::SHARED_SECRET_BYTES],
    ct_ptr: *mut [u8; ml_kem_1024::CT_BYTES],
) {
    let ek = black_box(unsafe { &*ek_ptr });
    if let Ok((ss, ct)) = ml_kem_1024::encaps(ek, &mut OpaqueRng) {
        unsafe {
            *ss_ptr = black_box(ss);
            *ct_ptr = black_box(ct);
        }
    }
}

/// Audit: RNG-driven ML-DSA-44 Sign, with runtime message and context
/// lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B) and
/// `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign_random__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *mut [u8; ml_dsa_44::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    if let Ok(sig) = ml_dsa_44::sign_random(sk, m, ctx, &mut OpaqueRng) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: RNG-driven ML-DSA-44 HashML-DSA Sign, with runtime digest and
/// context lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_sign_random__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *mut [u8; ml_dsa_44::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    if let Ok(sig) = ml_dsa_44::hash_sign_random(sk, ph, ctx, &mut OpaqueRng) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-44 Sign over a caller-built `M'` (`acvp` feature).
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `mp_ptr` (`mp_len` B), `rnd_ptr` (32 B) and
/// `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign_msg_repr__44(
    sk_ptr: *const [u8; ml_dsa_44::SK_BYTES],
    mp_ptr: *const u8,
    mp_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_44::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m_prime = black_box(unsafe { slice::from_raw_parts(mp_ptr, mp_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_44::sign_msg_repr(sk, m_prime, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-44 Verify over a caller-built `M'` (`acvp` feature).
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `mp_ptr` (`mp_len` B), `sig_ptr` (`SIG_BYTES`)
/// and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_verify_msg_repr__44(
    pk_ptr: *const [u8; ml_dsa_44::PK_BYTES],
    mp_ptr: *const u8,
    mp_len: usize,
    sig_ptr: *const [u8; ml_dsa_44::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let m_prime = black_box(unsafe { slice::from_raw_parts(mp_ptr, mp_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ok = ml_dsa_44::verify_msg_repr(pk, m_prime, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: RNG-driven ML-DSA-65 Sign, with runtime message and context
/// lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B) and
/// `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign_random__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *mut [u8; ml_dsa_65::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    if let Ok(sig) = ml_dsa_65::sign_random(sk, m, ctx, &mut OpaqueRng) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: RNG-driven ML-DSA-65 HashML-DSA Sign, with runtime digest and
/// context lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_sign_random__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *mut [u8; ml_dsa_65::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    if let Ok(sig) = ml_dsa_65::hash_sign_random(sk, ph, ctx, &mut OpaqueRng) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-65 Sign over a caller-built `M'` (`acvp` feature).
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `mp_ptr` (`mp_len` B), `rnd_ptr` (32 B) and
/// `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign_msg_repr__65(
    sk_ptr: *const [u8; ml_dsa_65::SK_BYTES],
    mp_ptr: *const u8,
    mp_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_65::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m_prime = black_box(unsafe { slice::from_raw_parts(mp_ptr, mp_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_65::sign_msg_repr(sk, m_prime, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-65 Verify over a caller-built `M'` (`acvp` feature).
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `mp_ptr` (`mp_len` B), `sig_ptr` (`SIG_BYTES`)
/// and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_verify_msg_repr__65(
    pk_ptr: *const [u8; ml_dsa_65::PK_BYTES],
    mp_ptr: *const u8,
    mp_len: usize,
    sig_ptr: *const [u8; ml_dsa_65::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let m_prime = black_box(unsafe { slice::from_raw_parts(mp_ptr, mp_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ok = ml_dsa_65::verify_msg_repr(pk, m_prime, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: RNG-driven ML-DSA-87 Sign, with runtime message and context
/// lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `m_ptr` (`m_len` B), `ctx_ptr` (`ctx_len` B) and
/// `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign_random__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    m_ptr: *const u8,
    m_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *mut [u8; ml_dsa_87::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m = black_box(unsafe { slice::from_raw_parts(m_ptr, m_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    if let Ok(sig) = ml_dsa_87::sign_random(sk, m, ctx, &mut OpaqueRng) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: RNG-driven ML-DSA-87 HashML-DSA Sign, with runtime digest and
/// context lengths.
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `digest_ptr` (`digest_len` B), `ctx_ptr`
/// (`ctx_len` B) and `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_hash_sign_random__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    digest_ptr: *const u8,
    digest_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *mut [u8; ml_dsa_87::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let digest = black_box(unsafe { slice::from_raw_parts(digest_ptr, digest_len) });
    let ctx = black_box(unsafe { slice::from_raw_parts(ctx_ptr, ctx_len) });
    let ph = PreHash::new(PreHash::OID_SHA512, digest);
    if let Ok(sig) = ml_dsa_87::hash_sign_random(sk, ph, ctx, &mut OpaqueRng) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-87 Sign over a caller-built `M'` (`acvp` feature).
///
/// # Safety
/// `sk_ptr` (`SK_BYTES`), `mp_ptr` (`mp_len` B), `rnd_ptr` (32 B) and
/// `sig_ptr` (`SIG_BYTES`) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_sign_msg_repr__87(
    sk_ptr: *const [u8; ml_dsa_87::SK_BYTES],
    mp_ptr: *const u8,
    mp_len: usize,
    rnd_ptr: *const [u8; 32],
    sig_ptr: *mut [u8; ml_dsa_87::SIG_BYTES],
) {
    let sk = black_box(unsafe { &*sk_ptr });
    let m_prime = black_box(unsafe { slice::from_raw_parts(mp_ptr, mp_len) });
    let rnd = black_box(unsafe { *rnd_ptr });
    if let Ok(sig) = ml_dsa_87::sign_msg_repr(sk, m_prime, &SigningRandomness(rnd)) {
        unsafe { *sig_ptr = black_box(sig) }
    }
}

/// Audit: ML-DSA-87 Verify over a caller-built `M'` (`acvp` feature).
///
/// # Safety
/// `pk_ptr` (`PK_BYTES`), `mp_ptr` (`mp_len` B), `sig_ptr` (`SIG_BYTES`)
/// and `ok_ptr` must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__mldsa_verify_msg_repr__87(
    pk_ptr: *const [u8; ml_dsa_87::PK_BYTES],
    mp_ptr: *const u8,
    mp_len: usize,
    sig_ptr: *const [u8; ml_dsa_87::SIG_BYTES],
    ok_ptr: *mut bool,
) {
    let pk = black_box(unsafe { &*pk_ptr });
    let m_prime = black_box(unsafe { slice::from_raw_parts(mp_ptr, mp_len) });
    let sig = black_box(unsafe { &*sig_ptr });
    let ok = ml_dsa_87::verify_msg_repr(pk, m_prime, sig);
    unsafe { *ok_ptr = black_box(ok) }
}

/// Audit: the named `PreHash` constructors and its accessors.
///
/// # Safety
/// `d32_ptr` (32 B), `d48_ptr` (48 B) and `d64_ptr` (64 B) must be valid.
#[no_mangle]
pub unsafe extern "C" fn audit__prehash(
    d32_ptr: *const [u8; 32],
    d48_ptr: *const [u8; 48],
    d64_ptr: *const [u8; 64],
) {
    let d32 = black_box(unsafe { &*d32_ptr });
    let d48 = black_box(unsafe { &*d48_ptr });
    let d64 = black_box(unsafe { &*d64_ptr });
    for ph in [
        PreHash::sha256(d32),
        PreHash::sha384(d48),
        PreHash::sha512(d64),
        PreHash::sha3_256(d32),
        PreHash::sha3_384(d48),
        PreHash::sha3_512(d64),
    ] {
        black_box((ph.oid(), ph.digest()));
    }
}
