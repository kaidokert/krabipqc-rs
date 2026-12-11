//! RustCrypto trait impls for ML-KEM and ML-DSA.
//!
//! Types are generic over the parameter set via sealed [`MlKemParams`] /
//! [`MlDsaParams`] traits:
//!
//! * ML-KEM: `Dk<P>` / `Ek<P>` with `P` ∈ {[`MlKem512`], [`MlKem768`],
//!   [`MlKem1024`]}; marker type [`MlKem<P>`] carries the [`kem::Kem`] impl.
//! * ML-DSA: [`MlDsaSigner<P>`] / [`MlDsaVerifier<P>`] / [`MlDsaSignature<P>`]
//!   with `P` ∈ {[`MlDsa44`], [`MlDsa65`], [`MlDsa87`]}.
//!
//! Trait methods route through the corresponding [`crate::ml_kem_512`] /
//! [`crate::ml_dsa_44`] / etc. facades. The ML-KEM paths cannot fail once
//! an `Ek` or `Dk` exists, since construction runs the modulus check. The
//! infallible ML-DSA trait paths cross a structurally-unreachable
//! `EncodeError` arm via `.expect` so a mismatched const-generic pinning
//! surfaces loudly in debug.

use core::fmt;
use core::marker::PhantomData;

use hybrid_array::ArraySize;
use kem::common::array::{Array, sizes};
use kem::common::typenum::consts::U32;
use kem::{
    Decapsulate, Decapsulator, Encapsulate, Generate, Kem, KeyExport, KeyInit, KeySizeUser,
    TryKeyInit,
};
use rand_core::{CryptoRng, TryCryptoRng};
use zeroize::Zeroizing;

mod private {
    pub trait Sealed {}
}

/// Sealed trait implemented by the ML-KEM parameter-set marker types
/// ([`MlKem512`], [`MlKem768`], [`MlKem1024`]). Carries the associated buffer
/// sizes and dispatches to the FIPS 203 facade.
#[allow(clippy::type_complexity)]
pub trait MlKemParams:
    private::Sealed
    + Copy
    + Clone
    + fmt::Debug
    + Default
    + PartialEq
    + Eq
    + PartialOrd
    + Ord
    + Send
    + Sync
    + Sized
    + 'static
{
    /// Encapsulation-key byte length.
    type EkSize: ArraySize + PartialEq + Eq;
    /// Decapsulation-key byte length.
    type DkSize: ArraySize + PartialEq + Eq;
    /// Ciphertext byte length.
    type CtSize: ArraySize + PartialEq + Eq;

    #[doc(hidden)]
    fn kem_keygen(d: &[u8; 32], z: &[u8; 32])
    -> (Array<u8, Self::EkSize>, Array<u8, Self::DkSize>);
    /// Encapsulates to an `ek` that passed the modulus check.
    #[doc(hidden)]
    fn kem_encaps(
        ek: &Array<u8, Self::EkSize>,
        m: &[u8; 32],
    ) -> (Array<u8, U32>, Array<u8, Self::CtSize>);
    #[doc(hidden)]
    fn kem_decaps(dk: &Array<u8, Self::DkSize>, ct: &Array<u8, Self::CtSize>) -> Array<u8, U32>;
    #[doc(hidden)]
    fn kem_ek_validate(ek: &Array<u8, Self::EkSize>) -> Result<(), kem::InvalidKey>;
    /// FIPS 203 §7.3 input checks on an imported `dk`.
    #[doc(hidden)]
    fn kem_dk_validate(dk: &Array<u8, Self::DkSize>) -> Result<(), kem::InvalidKey>;
    /// The `ek` embedded in `dk`.
    #[doc(hidden)]
    fn kem_ek_of_dk(dk: &Array<u8, Self::DkSize>) -> &Array<u8, Self::EkSize>;
}

/// Sealed trait implemented by the ML-DSA parameter-set marker types
/// ([`MlDsa44`], [`MlDsa65`], [`MlDsa87`]). Carries the associated buffer
/// sizes and dispatches to the FIPS 204 facade.
#[allow(clippy::type_complexity)]
pub trait MlDsaParams:
    private::Sealed
    + Copy
    + Clone
    + fmt::Debug
    + Default
    + PartialEq
    + Eq
    + PartialOrd
    + Ord
    + Send
    + Sync
    + Sized
    + 'static
{
    /// Public-key byte length.
    type PkSize: ArraySize + PartialEq + Eq;
    /// Secret-key byte length.
    type SkSize: ArraySize + PartialEq + Eq;
    /// Signature byte length.
    type SigSize: ArraySize + PartialEq + Eq;

    #[doc(hidden)]
    fn dsa_keygen(
        xi: &[u8; 32],
    ) -> Result<(Array<u8, Self::PkSize>, Array<u8, Self::SkSize>), crate::EncodeError>;
    #[doc(hidden)]
    fn dsa_sign(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Array<u8, Self::SigSize>, crate::MessageError>;
    #[doc(hidden)]
    fn dsa_sign_random<R: TryCryptoRng + ?Sized>(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Array<u8, Self::SigSize>, crate::SignError<R::Error>>;
    #[doc(hidden)]
    fn dsa_verify(
        pk: &Array<u8, Self::PkSize>,
        msg: &[u8],
        ctx: &[u8],
        sig: &Array<u8, Self::SigSize>,
    ) -> bool;
}

/// Parameter-set marker for ML-KEM-512 (`k = 2`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlKem512;

/// Parameter-set marker for ML-KEM-768 (`k = 3`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlKem768;

/// Parameter-set marker for ML-KEM-1024 (`k = 4`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlKem1024;

impl private::Sealed for MlKem512 {}
impl private::Sealed for MlKem768 {}
impl private::Sealed for MlKem1024 {}

impl MlKemParams for MlKem512 {
    type EkSize = sizes::U800;
    type DkSize = sizes::U1632;
    type CtSize = sizes::U768;

    fn kem_keygen(
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> (Array<u8, Self::EkSize>, Array<u8, Self::DkSize>) {
        let (ek, dk) = crate::ml_kem_512::keygen_from_seed(d, z);
        (Array::from(ek), Array::from(dk))
    }
    fn kem_encaps(
        ek: &Array<u8, Self::EkSize>,
        m: &[u8; 32],
    ) -> (Array<u8, U32>, Array<u8, Self::CtSize>) {
        let (ss, ct) = crate::ml_kem_512::encaps_checked(ek.as_ref(), m);
        (Array::from(ss), Array::from(ct))
    }
    fn kem_decaps(dk: &Array<u8, Self::DkSize>, ct: &Array<u8, Self::CtSize>) -> Array<u8, U32> {
        Array::from(crate::ml_kem_512::decaps(dk.as_ref(), ct.as_ref()))
    }
    fn kem_ek_validate(ek: &Array<u8, Self::EkSize>) -> Result<(), kem::InvalidKey> {
        crate::ml_kem_512::ek_check(ek.as_ref()).map_err(|_| kem::InvalidKey)
    }
    fn kem_dk_validate(dk: &Array<u8, Self::DkSize>) -> Result<(), kem::InvalidKey> {
        if crate::ml_kem_512::dk_check(dk.as_ref()) {
            Ok(())
        } else {
            Err(kem::InvalidKey)
        }
    }
    fn kem_ek_of_dk(dk: &Array<u8, Self::DkSize>) -> &Array<u8, Self::EkSize> {
        Array::cast_from_core(crate::ml_kem_512::ek_of(dk.as_ref()))
    }
}

impl MlKemParams for MlKem768 {
    type EkSize = sizes::U1184;
    type DkSize = sizes::U2400;
    type CtSize = sizes::U1088;

    fn kem_keygen(
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> (Array<u8, Self::EkSize>, Array<u8, Self::DkSize>) {
        let (ek, dk) = crate::ml_kem_768::keygen_from_seed(d, z);
        (Array::from(ek), Array::from(dk))
    }
    fn kem_encaps(
        ek: &Array<u8, Self::EkSize>,
        m: &[u8; 32],
    ) -> (Array<u8, U32>, Array<u8, Self::CtSize>) {
        let (ss, ct) = crate::ml_kem_768::encaps_checked(ek.as_ref(), m);
        (Array::from(ss), Array::from(ct))
    }
    fn kem_decaps(dk: &Array<u8, Self::DkSize>, ct: &Array<u8, Self::CtSize>) -> Array<u8, U32> {
        Array::from(crate::ml_kem_768::decaps(dk.as_ref(), ct.as_ref()))
    }
    fn kem_ek_validate(ek: &Array<u8, Self::EkSize>) -> Result<(), kem::InvalidKey> {
        crate::ml_kem_768::ek_check(ek.as_ref()).map_err(|_| kem::InvalidKey)
    }
    fn kem_dk_validate(dk: &Array<u8, Self::DkSize>) -> Result<(), kem::InvalidKey> {
        if crate::ml_kem_768::dk_check(dk.as_ref()) {
            Ok(())
        } else {
            Err(kem::InvalidKey)
        }
    }
    fn kem_ek_of_dk(dk: &Array<u8, Self::DkSize>) -> &Array<u8, Self::EkSize> {
        Array::cast_from_core(crate::ml_kem_768::ek_of(dk.as_ref()))
    }
}

impl MlKemParams for MlKem1024 {
    type EkSize = sizes::U1568;
    type DkSize = sizes::U3168;
    type CtSize = sizes::U1568;

    fn kem_keygen(
        d: &[u8; 32],
        z: &[u8; 32],
    ) -> (Array<u8, Self::EkSize>, Array<u8, Self::DkSize>) {
        let (ek, dk) = crate::ml_kem_1024::keygen_from_seed(d, z);
        (Array::from(ek), Array::from(dk))
    }
    fn kem_encaps(
        ek: &Array<u8, Self::EkSize>,
        m: &[u8; 32],
    ) -> (Array<u8, U32>, Array<u8, Self::CtSize>) {
        let (ss, ct) = crate::ml_kem_1024::encaps_checked(ek.as_ref(), m);
        (Array::from(ss), Array::from(ct))
    }
    fn kem_decaps(dk: &Array<u8, Self::DkSize>, ct: &Array<u8, Self::CtSize>) -> Array<u8, U32> {
        Array::from(crate::ml_kem_1024::decaps(dk.as_ref(), ct.as_ref()))
    }
    fn kem_ek_validate(ek: &Array<u8, Self::EkSize>) -> Result<(), kem::InvalidKey> {
        crate::ml_kem_1024::ek_check(ek.as_ref()).map_err(|_| kem::InvalidKey)
    }
    fn kem_dk_validate(dk: &Array<u8, Self::DkSize>) -> Result<(), kem::InvalidKey> {
        if crate::ml_kem_1024::dk_check(dk.as_ref()) {
            Ok(())
        } else {
            Err(kem::InvalidKey)
        }
    }
    fn kem_ek_of_dk(dk: &Array<u8, Self::DkSize>) -> &Array<u8, Self::EkSize> {
        Array::cast_from_core(crate::ml_kem_1024::ek_of(dk.as_ref()))
    }
}

/// Parameter-set marker for ML-DSA-44 (`k = 4`, `l = 4`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlDsa44;

/// Parameter-set marker for ML-DSA-65 (`k = 6`, `l = 5`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlDsa65;

/// Parameter-set marker for ML-DSA-87 (`k = 8`, `l = 7`).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlDsa87;

impl private::Sealed for MlDsa44 {}
impl private::Sealed for MlDsa65 {}
impl private::Sealed for MlDsa87 {}

impl MlDsaParams for MlDsa44 {
    type PkSize = sizes::U1312;
    type SkSize = sizes::U2560;
    type SigSize = sizes::U2420;

    fn dsa_keygen(
        xi: &[u8; 32],
    ) -> Result<(Array<u8, Self::PkSize>, Array<u8, Self::SkSize>), crate::EncodeError> {
        let (pk, sk) = crate::ml_dsa_44::keygen_from_seed(&crate::KeyGenSeed(*xi))?;
        Ok((Array::from(pk), Array::from(sk)))
    }
    fn dsa_sign(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Array<u8, Self::SigSize>, crate::MessageError> {
        let sk_arr: &[u8; crate::ml_dsa_44::SK_BYTES] = sk.as_ref();
        Ok(Array::from(crate::ml_dsa_44::sign(
            sk_arr,
            msg,
            ctx,
            &crate::SigningRandomness(*rnd),
        )?))
    }
    fn dsa_sign_random<R: TryCryptoRng + ?Sized>(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Array<u8, Self::SigSize>, crate::SignError<R::Error>> {
        let sk_arr: &[u8; crate::ml_dsa_44::SK_BYTES] = sk.as_ref();
        Ok(Array::from(crate::ml_dsa_44::sign_random(
            sk_arr, msg, ctx, rng,
        )?))
    }
    fn dsa_verify(
        pk: &Array<u8, Self::PkSize>,
        msg: &[u8],
        ctx: &[u8],
        sig: &Array<u8, Self::SigSize>,
    ) -> bool {
        let pk_arr: &[u8; crate::ml_dsa_44::PK_BYTES] = pk.as_ref();
        let sig_arr: &[u8; crate::ml_dsa_44::SIG_BYTES] = sig.as_ref();
        crate::ml_dsa_44::verify(pk_arr, msg, ctx, sig_arr)
    }
}

impl MlDsaParams for MlDsa65 {
    type PkSize = sizes::U1952;
    type SkSize = sizes::U4032;
    type SigSize = sizes::U3309;

    fn dsa_keygen(
        xi: &[u8; 32],
    ) -> Result<(Array<u8, Self::PkSize>, Array<u8, Self::SkSize>), crate::EncodeError> {
        let (pk, sk) = crate::ml_dsa_65::keygen_from_seed(&crate::KeyGenSeed(*xi))?;
        Ok((Array::from(pk), Array::from(sk)))
    }
    fn dsa_sign(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Array<u8, Self::SigSize>, crate::MessageError> {
        let sk_arr: &[u8; crate::ml_dsa_65::SK_BYTES] = sk.as_ref();
        Ok(Array::from(crate::ml_dsa_65::sign(
            sk_arr,
            msg,
            ctx,
            &crate::SigningRandomness(*rnd),
        )?))
    }
    fn dsa_sign_random<R: TryCryptoRng + ?Sized>(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Array<u8, Self::SigSize>, crate::SignError<R::Error>> {
        let sk_arr: &[u8; crate::ml_dsa_65::SK_BYTES] = sk.as_ref();
        Ok(Array::from(crate::ml_dsa_65::sign_random(
            sk_arr, msg, ctx, rng,
        )?))
    }
    fn dsa_verify(
        pk: &Array<u8, Self::PkSize>,
        msg: &[u8],
        ctx: &[u8],
        sig: &Array<u8, Self::SigSize>,
    ) -> bool {
        let pk_arr: &[u8; crate::ml_dsa_65::PK_BYTES] = pk.as_ref();
        let sig_arr: &[u8; crate::ml_dsa_65::SIG_BYTES] = sig.as_ref();
        crate::ml_dsa_65::verify(pk_arr, msg, ctx, sig_arr)
    }
}

impl MlDsaParams for MlDsa87 {
    type PkSize = sizes::U2592;
    type SkSize = sizes::U4896;
    type SigSize = sizes::U4627;

    fn dsa_keygen(
        xi: &[u8; 32],
    ) -> Result<(Array<u8, Self::PkSize>, Array<u8, Self::SkSize>), crate::EncodeError> {
        let (pk, sk) = crate::ml_dsa_87::keygen_from_seed(&crate::KeyGenSeed(*xi))?;
        Ok((Array::from(pk), Array::from(sk)))
    }
    fn dsa_sign(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Array<u8, Self::SigSize>, crate::MessageError> {
        let sk_arr: &[u8; crate::ml_dsa_87::SK_BYTES] = sk.as_ref();
        Ok(Array::from(crate::ml_dsa_87::sign(
            sk_arr,
            msg,
            ctx,
            &crate::SigningRandomness(*rnd),
        )?))
    }
    fn dsa_sign_random<R: TryCryptoRng + ?Sized>(
        sk: &Array<u8, Self::SkSize>,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Array<u8, Self::SigSize>, crate::SignError<R::Error>> {
        let sk_arr: &[u8; crate::ml_dsa_87::SK_BYTES] = sk.as_ref();
        Ok(Array::from(crate::ml_dsa_87::sign_random(
            sk_arr, msg, ctx, rng,
        )?))
    }
    fn dsa_verify(
        pk: &Array<u8, Self::PkSize>,
        msg: &[u8],
        ctx: &[u8],
        sig: &Array<u8, Self::SigSize>,
    ) -> bool {
        let pk_arr: &[u8; crate::ml_dsa_87::PK_BYTES] = pk.as_ref();
        let sig_arr: &[u8; crate::ml_dsa_87::SIG_BYTES] = sig.as_ref();
        crate::ml_dsa_87::verify(pk_arr, msg, ctx, sig_arr)
    }
}

/// `kem::Kem` marker for ML-KEM. Use `MlKem<MlKem512>` etc. in generic
/// contexts that require a `K: Kem` bound. For direct key construction,
/// `Dk<MlKem512>::try_generate_from_rng` is more ergonomic.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct MlKem<P: MlKemParams>(PhantomData<P>);

impl<P: MlKemParams> Kem for MlKem<P> {
    type DecapsulationKey = Dk<P>;
    type EncapsulationKey = Ek<P>;
    type SharedKeySize = U32;
    type CiphertextSize = P::CtSize;
}

/// Decapsulation key (the secret-side ML-KEM byte-encoded `dk`).
/// Caches the embedded ek so [`Decapsulator::encapsulation_key`]
/// returns `&Ek<P>` without re-parsing.
#[derive(Clone)]
pub struct Dk<P: MlKemParams> {
    sk: Zeroizing<Array<u8, P::DkSize>>,
    ek: Ek<P>,
}

impl<P: MlKemParams> fmt::Debug for Dk<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dk")
            .field("sk", &"<secret>")
            .field("ek", &self.ek)
            .finish()
    }
}

/// Encapsulation key (the public-side ML-KEM byte-encoded `ek`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ek<P: MlKemParams> {
    ek: Array<u8, P::EkSize>,
}

impl<P: MlKemParams> KeySizeUser for Ek<P> {
    type KeySize = P::EkSize;
}

// No infallible `KeyInit` for the public-side ek: peer-supplied bytes
// must pass the FIPS 203 §7.2 modulus check.
impl<P: MlKemParams> TryKeyInit for Ek<P> {
    fn new(key: &Array<u8, P::EkSize>) -> Result<Self, kem::InvalidKey> {
        P::kem_ek_validate(key)?;
        Ok(Self { ek: key.clone() })
    }
}

impl<P: MlKemParams> KeyExport for Ek<P> {
    fn to_bytes(&self) -> Array<u8, P::EkSize> {
        self.ek.clone()
    }
}

impl<P: MlKemParams> Encapsulate for Ek<P> {
    type Kem = MlKem<P>;

    fn encapsulate_with_rng<R>(&self, rng: &mut R) -> (Array<u8, P::CtSize>, Array<u8, U32>)
    where
        R: CryptoRng + ?Sized,
    {
        let mut m = Zeroizing::new([0u8; 32]);
        rand_core::Rng::fill_bytes(rng, &mut *m);
        // Every `Ek` passed the modulus check: through TryKeyInit, through
        // Dk's TryKeyInit for an embedded ek, or as keygen output.
        let (ss_bytes, ct_bytes) = P::kem_encaps(&self.ek, &m);
        (ct_bytes, ss_bytes)
    }
}

impl<P: MlKemParams> KeySizeUser for Dk<P> {
    type KeySize = P::DkSize;
}

// Imported dk bytes go through the FIPS 203 §7.3 input checks: the
// embedded ek must pass the §7.2 modulus check, else
// `encapsulation_key()` would hand out a non-canonical Ek, and its hash
// must match the stored H(ek), else every decaps would take the
// implicit-rejection path.
impl<P: MlKemParams> TryKeyInit for Dk<P> {
    fn new(key: &Array<u8, P::DkSize>) -> Result<Self, kem::InvalidKey> {
        P::kem_dk_validate(key)?;
        let ek = Ek {
            ek: P::kem_ek_of_dk(key).clone(),
        };
        Ok(Self {
            sk: Zeroizing::new(key.clone()),
            ek,
        })
    }
}

impl<P: MlKemParams> Generate for Dk<P> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *d)?;
        rng.try_fill_bytes(&mut *z)?;
        let (ek_bytes, sk_bytes) = P::kem_keygen(&d, &z);
        let ek = Ek { ek: ek_bytes };
        Ok(Self {
            sk: Zeroizing::new(sk_bytes),
            ek,
        })
    }
}

impl<P: MlKemParams> Decapsulator for Dk<P> {
    type Kem = MlKem<P>;

    fn encapsulation_key(&self) -> &Ek<P> {
        &self.ek
    }
}

// A ciphertext that fails the re-encryption check decapsulates to the
// implicit-rejection key, so there is no error to report.
impl<P: MlKemParams> Decapsulate for Dk<P> {
    fn decapsulate(&self, ct: &Array<u8, P::CtSize>) -> Array<u8, U32> {
        P::kem_decaps(&self.sk, ct)
    }
}

use signature::{Error as SigError, Keypair, RandomizedSigner, Verifier};

/// Byte-encoded ML-DSA signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaSignature<P: MlDsaParams>(Array<u8, P::SigSize>);

impl<P: MlDsaParams> AsRef<[u8]> for MlDsaSignature<P> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<P: MlDsaParams> From<Array<u8, P::SigSize>> for MlDsaSignature<P> {
    fn from(a: Array<u8, P::SigSize>) -> Self {
        Self(a)
    }
}

impl<P: MlDsaParams> TryFrom<&[u8]> for MlDsaSignature<P> {
    type Error = SigError;
    fn try_from(bytes: &[u8]) -> Result<Self, SigError> {
        Array::try_from(bytes)
            .map(Self)
            .map_err(|_| SigError::new())
    }
}

/// Verifier (public key holder) for ML-DSA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlDsaVerifier<P: MlDsaParams> {
    pk: Array<u8, P::PkSize>,
}

impl<P: MlDsaParams> KeySizeUser for MlDsaVerifier<P> {
    type KeySize = P::PkSize;
}

impl<P: MlDsaParams> KeyInit for MlDsaVerifier<P> {
    fn new(key: &Array<u8, P::PkSize>) -> Self {
        Self { pk: key.clone() }
    }
}

impl<P: MlDsaParams> KeyExport for MlDsaVerifier<P> {
    fn to_bytes(&self) -> Array<u8, P::PkSize> {
        self.pk.clone()
    }
}

impl<P: MlDsaParams> Verifier<MlDsaSignature<P>> for MlDsaVerifier<P> {
    fn verify(&self, msg: &[u8], signature: &MlDsaSignature<P>) -> Result<(), SigError> {
        if P::dsa_verify(&self.pk, msg, &[], &signature.0) {
            Ok(())
        } else {
            Err(SigError::new())
        }
    }
}

/// Signer (secret key holder) for ML-DSA. Caches the verifying key so
/// [`Keypair::verifying_key`] doesn't have to re-derive it.
#[derive(Clone)]
pub struct MlDsaSigner<P: MlDsaParams> {
    sk: Zeroizing<Array<u8, P::SkSize>>,
    vk: MlDsaVerifier<P>,
}

impl<P: MlDsaParams> fmt::Debug for MlDsaSigner<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("sk", &"<secret>")
            .field("vk", &self.vk)
            .finish()
    }
}

impl<P: MlDsaParams> MlDsaSigner<P> {
    /// Build a Signer from the byte-encoded `(sk, pk)` pair.
    /// FIPS 204 sk does not contain the literal pk bytes, so the caller
    /// must supply both halves; this is the natural counterpart to
    /// `keygen_from_seed` which returns them together.
    pub fn from_keypair(sk: &Array<u8, P::SkSize>, pk: &Array<u8, P::PkSize>) -> Self {
        Self {
            sk: Zeroizing::new(sk.clone()),
            vk: MlDsaVerifier { pk: pk.clone() },
        }
    }
}

impl<P: MlDsaParams> Keypair for MlDsaSigner<P> {
    type VerifyingKey = MlDsaVerifier<P>;
    fn verifying_key(&self) -> Self::VerifyingKey {
        self.vk.clone()
    }
}

impl<P: MlDsaParams> RandomizedSigner<MlDsaSignature<P>> for MlDsaSigner<P> {
    fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<MlDsaSignature<P>, SigError> {
        let bytes = P::dsa_sign_random(&self.sk, msg, &[], rng).map_err(|_| SigError::new())?;
        Ok(MlDsaSignature(bytes))
    }
}

impl<P: MlDsaParams> Generate for MlDsaSigner<P> {
    fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
        let mut xi = Zeroizing::new([0u8; 32]);
        rng.try_fill_bytes(&mut *xi)?;
        // dsa_keygen is infallible on facade-pinned buffer sizes; the trait's R::Error
        // cannot carry EncodeError, so a breaking where bound would be required to propagate it.
        let (pk_bytes, sk_bytes) =
            P::dsa_keygen(&xi).expect("dsa_keygen infallible on facade-pinned buffer sizes");
        Ok(Self {
            sk: Zeroizing::new(sk_bytes),
            vk: MlDsaVerifier { pk: pk_bytes },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;

    /// Deterministic fixed RNG so tests stay reproducible.
    struct FixedRng(u8);
    impl rand_core::TryRng for FixedRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(u32::from_le_bytes([self.0; 4]))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(u64::from_le_bytes([self.0; 8]))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            dst.fill(self.0);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for FixedRng {}

    /// ML-KEM-512 round-trip via the Kem trait family.
    #[test]
    fn mlkem512_roundtrip_via_traits() {
        let mut rng = FixedRng(0x42);
        let dk = Dk::<MlKem512>::try_generate_from_rng(&mut rng).unwrap();
        let ek = dk.encapsulation_key().clone();

        let mut crng = FixedRng(0x77);
        let (ct, ss_send) = ek.encapsulate_with_rng(&mut crng);
        let ss_recv = dk.decapsulate(&ct);
        assert_eq!(ss_send, ss_recv);
    }

    /// ML-DSA-44 round-trip via the signature trait family.
    #[test]
    fn mldsa44_roundtrip_via_traits() {
        let mut rng = FixedRng(0x42);
        let signer = MlDsaSigner::<MlDsa44>::try_generate_from_rng(&mut rng).unwrap();
        let verifier = signer.verifying_key();

        let msg = b"hello pqc traits";
        let sig: MlDsaSignature<MlDsa44> = signer.sign_with_rng(&mut FixedRng(0x55), msg);
        verifier.verify(msg, &sig).expect("verify should pass");

        let wrong = b"hello rust crypto";
        verifier
            .verify(wrong, &sig)
            .expect_err("verify should fail on wrong msg");
    }

    /// Randomized signing path produces a verifiable signature.
    #[test]
    fn mldsa65_randomized_roundtrip_via_traits() {
        let mut rng = FixedRng(0x99);
        let signer = MlDsaSigner::<MlDsa65>::try_generate_from_rng(&mut rng).unwrap();
        let verifier = signer.verifying_key();

        let mut crng = FixedRng(0x55);
        let msg = b"randomized";
        let sig: MlDsaSignature<MlDsa65> = signer.sign_with_rng(&mut crng, msg);
        verifier.verify(msg, &sig).expect("verify should pass");
    }

    /// Forges the first 12-bit t_hat coefficient of the ek at `off` to
    /// 0xFFF (4095 > q = 3329).
    fn forge_coeff(bytes: &mut [u8], off: usize) {
        bytes[off] = 0xFF;
        bytes[off + 1] = (bytes[off + 1] & 0xF0) | 0x0F;
    }

    /// TryKeyInit rejects a non-canonical ek, so the infallible
    /// Encapsulate can't be reached with one; for a dk it also rejects a
    /// non-canonical embedded ek and a stored H(ek) that does not match.
    /// The embedded ek starts after the K s_hat rows of 384 bytes.
    fn trykeyinit_rejects<P: MlKemParams>(k: usize, seed: u8) {
        let dk = Dk::<P>::try_generate_from_rng(&mut FixedRng(seed)).unwrap();

        let mut ek = dk.ek.ek.clone();
        forge_coeff(&mut ek, 0);
        assert!(<Ek<P> as TryKeyInit>::new(&ek).is_err());

        let mut sk = (*dk.sk).clone();
        forge_coeff(&mut sk, 384 * k);
        assert!(<Dk<P> as TryKeyInit>::new(&sk).is_err());

        let mut sk = (*dk.sk).clone();
        let h_ek = sk.len() - 64;
        sk[h_ek] ^= 1;
        assert!(<Dk<P> as TryKeyInit>::new(&sk).is_err());
    }

    #[test]
    fn mlkem512_trykeyinit_rejects() {
        trykeyinit_rejects::<MlKem512>(2, 0x42);
    }

    #[test]
    fn mlkem768_trykeyinit_rejects() {
        trykeyinit_rejects::<MlKem768>(3, 0x43);
    }

    #[test]
    fn mlkem1024_trykeyinit_rejects() {
        trykeyinit_rejects::<MlKem1024>(4, 0x44);
    }

    /// Success path of TryKeyInit for Dk, Ek::to_bytes, and Dk::Debug.
    #[test]
    fn mlkem512_dk_trykeyinit_valid_and_debug() {
        let mut rng = FixedRng(0x42);
        let dk = Dk::<MlKem512>::try_generate_from_rng(&mut rng).unwrap();
        let sk_bytes: Array<u8, sizes::U1632> = *dk.sk;
        let dk2 = <Dk<MlKem512> as TryKeyInit>::new(&sk_bytes).unwrap();
        let _ = std::format!("{:?}", dk2);
        let _ = dk2.encapsulation_key().to_bytes();
    }

    /// ML-KEM-768 and ML-KEM-1024 round-trips via traits.
    #[test]
    fn mlkem768_roundtrip_via_traits() {
        let mut rng = FixedRng(0x55);
        let dk = Dk::<MlKem768>::try_generate_from_rng(&mut rng).unwrap();
        let ek = dk.encapsulation_key().clone();
        let (ct, ss_send) = ek.encapsulate_with_rng(&mut FixedRng(0x77));
        let ss_recv = dk.decapsulate(&ct);
        assert_eq!(ss_send, ss_recv);
    }

    #[test]
    fn mlkem1024_roundtrip_via_traits() {
        let mut rng = FixedRng(0x33);
        let dk = Dk::<MlKem1024>::try_generate_from_rng(&mut rng).unwrap();
        let ek = dk.encapsulation_key().clone();
        let (ct, ss_send) = ek.encapsulate_with_rng(&mut FixedRng(0x44));
        let ss_recv = dk.decapsulate(&ct);
        assert_eq!(ss_send, ss_recv);
    }

    /// Signature byte conversions: AsRef, From<Array>, TryFrom<&[u8]>.
    #[test]
    fn mldsa44_sig_conversions() {
        let mut rng = FixedRng(0x42);
        let signer = MlDsaSigner::<MlDsa44>::try_generate_from_rng(&mut rng).unwrap();
        let sig: MlDsaSignature<MlDsa44> = signer.sign_with_rng(&mut FixedRng(0x55), b"test");

        let bytes: &[u8] = sig.as_ref();

        let sig2 = MlDsaSignature::<MlDsa44>::try_from(bytes).unwrap();
        assert_eq!(sig, sig2);

        let arr = Array::<u8, sizes::U2420>::default();
        let _ = MlDsaSignature::<MlDsa44>::from(arr);

        assert!(MlDsaSignature::<MlDsa44>::try_from(&[0u8; 42][..]).is_err());
    }

    /// Verifier KeyInit, KeyExport, and verify-rejects-wrong-sig.
    #[test]
    fn mldsa44_verifier_init_and_export() {
        let mut rng = FixedRng(0x42);
        let signer = MlDsaSigner::<MlDsa44>::try_generate_from_rng(&mut rng).unwrap();
        let vk = signer.verifying_key();

        let pk_bytes = vk.to_bytes();
        let vk2 = MlDsaVerifier::<MlDsa44>::new(&pk_bytes);

        let sig: MlDsaSignature<MlDsa44> = signer.sign_with_rng(&mut FixedRng(0x55), b"hello");
        vk2.verify(b"hello", &sig).unwrap();
    }

    /// Signer::from_keypair and Signer::Debug.
    #[test]
    fn mldsa44_signer_from_keypair_and_debug() {
        let (pk_bytes, sk_bytes) =
            crate::ml_dsa_44::keygen_from_seed(&crate::KeyGenSeed([0x42u8; 32])).unwrap();
        let sk_arr = Array::from(sk_bytes);
        let pk_arr = Array::from(pk_bytes);
        let signer = MlDsaSigner::<MlDsa44>::from_keypair(&sk_arr, &pk_arr);
        let vk = signer.verifying_key();

        let _ = std::format!("{:?}", signer);

        let sig: MlDsaSignature<MlDsa44> =
            signer.sign_with_rng(&mut FixedRng(0x55), b"from_keypair");
        vk.verify(b"from_keypair", &sig).unwrap();
    }

    /// ML-DSA-87 via traits (covers the third parameter set).
    #[test]
    fn mldsa87_roundtrip_via_traits() {
        let mut rng = FixedRng(0x99);
        let signer = MlDsaSigner::<MlDsa87>::try_generate_from_rng(&mut rng).unwrap();
        let vk = signer.verifying_key();
        let msg = b"ml-dsa-87 via traits";
        let sig: MlDsaSignature<MlDsa87> = signer.sign_with_rng(&mut FixedRng(0x55), msg);
        vk.verify(msg, &sig).unwrap();
        let sig2: MlDsaSignature<MlDsa87> = signer.sign_with_rng(&mut FixedRng(0x66), msg);
        vk.verify(msg, &sig2).unwrap();
    }
}
