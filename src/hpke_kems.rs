// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Two HPKE KEMs the `hpke` crate does not ship, implemented here on its
//! public `Kem` trait so its key schedule and AEADs do the rest:
//!
//! - ML-KEM-512 (KEM id 0x0040, draft-ietf-hpke-pq): the ML-KEM shared
//!   secret is the HPKE shared secret (JOSE HPKE-14).
//! - DHKEM(X448, HKDF-SHA512) (KEM id 0x0021, RFC 9180 section 4.1;
//!   JOSE HPKE-5 and HPKE-6).

use hpke::hybrid_array::typenum::{Unsigned, U32, U56, U64};
use hpke::hybrid_array::Array;
use hpke::kem::SharedSecret;
use hpke::rand_core::CryptoRng;
use hpke::{Deserializable, HpkeError, Kem, Serializable};
use ml_kem::{Decapsulate, Encapsulate, FromSeed, KeyExport, KeySizeUser, TryKeyInit as _};
use subtle::{Choice, ConstantTimeEq};

fn check_len(expected: usize, given: usize) -> Result<(), HpkeError> {
    if expected == given {
        Ok(())
    } else {
        Err(HpkeError::IncorrectInputLength(expected, given))
    }
}

// ---------------------------------------------------------------------------
// ML-KEM-512.

pub mod mlkem512 {
    use super::*;

    type P = ml_kem::MlKem512;
    const KEM_ID: u16 = 0x0040;

    #[derive(Clone)]
    pub struct PrivateKey(pub [u8; 64]);

    impl ConstantTimeEq for PrivateKey {
        fn ct_eq(&self, other: &Self) -> Choice {
            self.0.ct_eq(&other.0)
        }
    }

    impl Serializable for PrivateKey {
        type OutputSize = U64;
        fn write_exact(&self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0);
        }
    }

    impl Deserializable for PrivateKey {
        fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
            check_len(64, encoded.len())?;
            Ok(PrivateKey(encoded.try_into().map_err(|_| HpkeError::ValidationError)?))
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PublicKey(pub Vec<u8>);

    impl Serializable for PublicKey {
        type OutputSize = <ml_kem::EncapsulationKey<P> as KeySizeUser>::KeySize;
        fn write_exact(&self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0);
        }
    }

    impl Deserializable for PublicKey {
        fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
            check_len(Self::OutputSize::USIZE, encoded.len())?;
            let key = Array::try_from(encoded).map_err(|_| HpkeError::ValidationError)?;
            ml_kem::EncapsulationKey::<P>::new(&key).map_err(|_| HpkeError::ValidationError)?;
            Ok(PublicKey(encoded.to_vec()))
        }
    }

    #[derive(Clone)]
    pub struct EncappedKey(pub Vec<u8>);

    impl Serializable for EncappedKey {
        type OutputSize = <P as ml_kem::Kem>::CiphertextSize;
        fn write_exact(&self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0);
        }
    }

    impl Deserializable for EncappedKey {
        fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
            check_len(Self::OutputSize::USIZE, encoded.len())?;
            Ok(EncappedKey(encoded.to_vec()))
        }
    }

    pub struct MlKem512;

    impl Kem for MlKem512 {
        type PublicKey = PublicKey;
        type PrivateKey = PrivateKey;
        type EncappedKey = EncappedKey;
        type NSecret = U32;
        const KEM_ID: u16 = KEM_ID;

        fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
            let (_, ek) = P::from_seed(&sk.0.into());
            PublicKey(ek.to_bytes().to_vec())
        }

        // draft-ietf-hpke-pq: dk = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 64).
        fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
            use shake::{ExtendableOutput, Update, XofReader};
            let mut h = shake::Shake256::default();
            h.update(ikm);
            h.update(b"HPKE-v1");
            h.update(b"KEM");
            h.update(&KEM_ID.to_be_bytes());
            h.update(&(b"DeriveKeyPair".len() as u16).to_be_bytes());
            h.update(b"DeriveKeyPair");
            h.update(&64u16.to_be_bytes());
            let mut seed = [0u8; 64];
            h.finalize_xof().read(&mut seed);
            let sk = PrivateKey(seed);
            let pk = Self::sk_to_pk(&sk);
            (sk, pk)
        }

        fn decap(sk: &PrivateKey, pk_sender_id: Option<&PublicKey>, enc: &EncappedKey) -> Result<SharedSecret<Self>, HpkeError> {
            if pk_sender_id.is_some() {
                return Err(HpkeError::DecapError);
            }
            let (dk, _) = P::from_seed(&sk.0.into());
            let ss = dk.decapsulate_slice(&enc.0).map_err(|_| HpkeError::DecapError)?;
            Ok(SharedSecret(Array::try_from(&ss[..]).map_err(|_| HpkeError::DecapError)?))
        }

        fn encap_with_rng(pk: &PublicKey, sender: Option<(&PrivateKey, &PublicKey)>, rng: &mut impl CryptoRng) -> Result<(SharedSecret<Self>, EncappedKey), HpkeError> {
            if sender.is_some() {
                return Err(HpkeError::EncapError);
            }
            let key = Array::try_from(&pk.0[..]).map_err(|_| HpkeError::EncapError)?;
            let ek = ml_kem::EncapsulationKey::<P>::new(&key).map_err(|_| HpkeError::EncapError)?;
            let (ct, ss) = ek.encapsulate_with_rng(rng);
            Ok((SharedSecret(Array::try_from(&ss[..]).map_err(|_| HpkeError::EncapError)?), EncappedKey(ct.to_vec())))
        }
    }
}

// ---------------------------------------------------------------------------
// DHKEM(X448, HKDF-SHA512).

pub mod x448kem {
    use super::*;
    use hkdf::Hkdf;
    use sha2::Sha512;

    const KEM_ID: u16 = 0x0021;
    const BASE: [u8; 56] = {
        let mut b = [0u8; 56];
        b[0] = 5;
        b
    };

    fn suite_id() -> [u8; 5] {
        let id = KEM_ID.to_be_bytes();
        [b'K', b'E', b'M', id[0], id[1]]
    }

    fn labeled_extract(label: &[u8], ikm: &[u8]) -> Hkdf<Sha512> {
        let mut labeled = b"HPKE-v1".to_vec();
        labeled.extend_from_slice(&suite_id());
        labeled.extend_from_slice(label);
        labeled.extend_from_slice(ikm);
        Hkdf::<Sha512>::new(Some(&[]), &labeled)
    }

    fn labeled_expand(prk: &Hkdf<Sha512>, label: &[u8], info: &[u8], out: &mut [u8]) {
        let mut labeled = (out.len() as u16).to_be_bytes().to_vec();
        labeled.extend_from_slice(b"HPKE-v1");
        labeled.extend_from_slice(&suite_id());
        labeled.extend_from_slice(label);
        labeled.extend_from_slice(info);
        let _ = prk.expand(&labeled, out);
    }

    fn public_of(sk: &[u8; 56]) -> [u8; 56] {
        x448::x448_unchecked(*sk, BASE)
    }

    fn shared(dh: &[u8; 56], enc: &[u8; 56], pk_r: &[u8; 56]) -> SharedSecret<X448HkdfSha512> {
        let prk = labeled_extract(b"eae_prk", dh);
        let mut context = enc.to_vec();
        context.extend_from_slice(pk_r);
        let mut out = Array::<u8, U64>::default();
        labeled_expand(&prk, b"shared_secret", &context, &mut out);
        SharedSecret(out)
    }

    #[derive(Clone)]
    pub struct PrivateKey(pub [u8; 56]);

    impl ConstantTimeEq for PrivateKey {
        fn ct_eq(&self, other: &Self) -> Choice {
            self.0.ct_eq(&other.0)
        }
    }

    impl Serializable for PrivateKey {
        type OutputSize = U56;
        fn write_exact(&self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0);
        }
    }

    impl Deserializable for PrivateKey {
        fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
            check_len(56, encoded.len())?;
            Ok(PrivateKey(encoded.try_into().map_err(|_| HpkeError::ValidationError)?))
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PublicKey(pub [u8; 56]);

    impl Serializable for PublicKey {
        type OutputSize = U56;
        fn write_exact(&self, buf: &mut [u8]) {
            buf.copy_from_slice(&self.0);
        }
    }

    impl Deserializable for PublicKey {
        fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
            check_len(56, encoded.len())?;
            Ok(PublicKey(encoded.try_into().map_err(|_| HpkeError::ValidationError)?))
        }
    }

    pub struct X448HkdfSha512;

    impl Kem for X448HkdfSha512 {
        type PublicKey = PublicKey;
        type PrivateKey = PrivateKey;
        type EncappedKey = PublicKey;
        type NSecret = U64;
        const KEM_ID: u16 = KEM_ID;

        fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
            PublicKey(public_of(&sk.0))
        }

        // RFC 9180 section 7.1.3.
        fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
            let prk = labeled_extract(b"dkp_prk", ikm);
            let mut sk = [0u8; 56];
            labeled_expand(&prk, b"sk", b"", &mut sk);
            let pk = public_of(&sk);
            (PrivateKey(sk), PublicKey(pk))
        }

        fn decap(sk: &PrivateKey, pk_sender_id: Option<&PublicKey>, enc: &PublicKey) -> Result<SharedSecret<Self>, HpkeError> {
            if pk_sender_id.is_some() {
                return Err(HpkeError::DecapError);
            }
            let dh = x448::x448(sk.0, enc.0).ok_or(HpkeError::DecapError)?;
            Ok(shared(&dh, &enc.0, &public_of(&sk.0)))
        }

        fn encap_with_rng(pk: &PublicKey, sender: Option<(&PrivateKey, &PublicKey)>, rng: &mut impl CryptoRng) -> Result<(SharedSecret<Self>, PublicKey), HpkeError> {
            if sender.is_some() {
                return Err(HpkeError::EncapError);
            }
            let mut eph = [0u8; 56];
            rng.fill_bytes(&mut eph);
            let enc = public_of(&eph);
            let dh = x448::x448(eph, pk.0).ok_or(HpkeError::EncapError)?;
            Ok((shared(&dh, &enc, &pk.0), PublicKey(enc)))
        }
    }
}

pub use mlkem512::MlKem512;
pub use x448kem::X448HkdfSha512;
