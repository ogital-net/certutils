use std::ffi::c_void;
use std::ptr;

use aws_lc_sys::{
    d2i_PKCS8_PRIV_KEY_INFO, d2i_PUBKEY, i2d_PKCS8_PRIV_KEY_INFO, i2d_PUBKEY, BN_get_word, BN_new,
    BN_set_word, EC_GROUP_get_curve_name, EC_KEY_free, EC_KEY_generate_key, EC_KEY_get0_group,
    EC_KEY_get0_private_key, EC_KEY_new_by_curve_name, EVP_PKEY_assign, EVP_PKEY_get0_EC_KEY,
    EVP_PKEY_get0_RSA, EVP_PKEY_id, EVP_PKEY_new, NID_X9_62_prime256v1, NID_secp384r1,
    NID_secp521r1, PEM_write_bio_PKCS8_PRIV_KEY_INFO, PEM_write_bio_PUBKEY,
    PKCS8_PRIV_KEY_INFO_free, RSA_bits, RSA_generate_key_ex, RSA_get0_key, RSA_new, EVP_PKCS82PKEY,
    EVP_PKEY2PKCS8, EVP_PKEY_EC, EVP_PKEY_RSA, PKCS8_PRIV_KEY_INFO, RSA_F4,
};
#[cfg(feature = "pq")]
use aws_lc_sys::{
    EVP_PKEY_CTX_free, EVP_PKEY_CTX_new_id, EVP_PKEY_CTX_pqdsa_set_params,
    EVP_PKEY_get_private_seed, EVP_PKEY_get_raw_private_key, EVP_PKEY_keygen, EVP_PKEY_keygen_init,
    EVP_PKEY_pqdsa_get_type, EVP_PKEY_PQDSA, NID_MLDSA44, NID_MLDSA65, NID_MLDSA87,
};

#[cfg(feature = "pq")]
use crate::key::MlDsaParameterSet;

use super::der;
use super::owned::{BigNumber, Owned, PrivateKey, PublicKey, Rsa};
use super::pem;
use super::{Error, ErrorQueueGuard, Result};

type PrivateKeyInfo = Owned<PKCS8_PRIV_KEY_INFO>;

const MIN_RSA_BITS: u32 = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyAlgorithm {
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    EcdsaP521Sha512,
    #[cfg(feature = "pq")]
    MlDsa(MlDsaParameterSet),
    RsaPkcs1,
}

impl PrivateKey {
    pub(crate) fn generate_p256() -> Result<Self> {
        Self::generate_ec(NID_X9_62_prime256v1)
    }

    pub(crate) fn generate_p384() -> Result<Self> {
        Self::generate_ec(NID_secp384r1)
    }

    pub(crate) fn generate_p521() -> Result<Self> {
        Self::generate_ec(NID_secp521r1)
    }

    #[cfg(feature = "pq")]
    pub(crate) fn generate_ml_dsa(parameter_set: MlDsaParameterSet) -> Result<Self> {
        let _errors = ErrorQueueGuard::new();
        let nid = match parameter_set {
            MlDsaParameterSet::MlDsa44 => NID_MLDSA44,
            MlDsaParameterSet::MlDsa65 => NID_MLDSA65,
            MlDsaParameterSet::MlDsa87 => NID_MLDSA87,
        };
        // SAFETY: AWS-LC allocates a fresh EVP_PKEY_CTX with no aliases.
        let context = unsafe {
            Owned::from_raw(
                EVP_PKEY_CTX_new_id(EVP_PKEY_PQDSA, ptr::null_mut()),
                EVP_PKEY_CTX_free,
            )?
        };
        let mut key = ptr::null_mut();
        // SAFETY: `context` is live and uniquely owned; `key` is a writable output pointer
        // that receives a freshly owned EVP_PKEY on success.
        let generated = unsafe {
            EVP_PKEY_keygen_init(context.as_ptr()) == 1
                && EVP_PKEY_CTX_pqdsa_set_params(context.as_ptr(), nid) == 1
                && EVP_PKEY_keygen(context.as_ptr(), &mut key) == 1
        };
        // SAFETY: `key` is either null or a uniquely owned EVP_PKEY allocated by AWS-LC;
        // wrapping it immediately ensures cleanup even if an earlier step failed.
        let key = unsafe { Self::from_raw(key) };
        if !generated {
            return Err(Error::Crypto);
        }
        key
    }

    fn generate_ec(curve: i32) -> Result<Self> {
        let _errors = ErrorQueueGuard::new();
        // SAFETY: This allocates a fresh EC key with no aliases.
        let key = unsafe { Owned::from_raw(EC_KEY_new_by_curve_name(curve), EC_KEY_free)? };

        // SAFETY: `key` points to a live, uniquely owned EC_KEY.
        if unsafe { EC_KEY_generate_key(key.as_ptr()) } != 1 {
            return Err(Error::Crypto);
        }

        // SAFETY: This allocates a fresh EVP_PKEY with no aliases.
        let pkey = unsafe { Self::from_raw(EVP_PKEY_new())? };

        // SAFETY: Both pointers are live and uniquely owned. On success,
        // EVP_PKEY_assign takes ownership of `key`.
        if unsafe { EVP_PKEY_assign(pkey.as_ptr(), EVP_PKEY_EC, key.as_ptr().cast::<c_void>()) }
            != 1
        {
            return Err(Error::Crypto);
        }

        std::mem::forget(key);
        Ok(pkey)
    }

    pub(crate) fn generate_rsa(bits: u32) -> Result<Self> {
        let _errors = ErrorQueueGuard::new();
        // SAFETY: AWS-LC returns fresh, uniquely owned values.
        let rsa = unsafe { Rsa::from_raw(RSA_new())? };
        let exponent = unsafe { BigNumber::from_raw(BN_new())? };
        // SAFETY: `exponent` and `rsa` are live and uniquely owned. AWS-LC
        // generates the private key using its configured random source.
        if unsafe { BN_set_word(exponent.as_ptr(), RSA_F4 as _) } != 1
            || unsafe {
                RSA_generate_key_ex(
                    rsa.as_ptr(),
                    i32::try_from(bits).map_err(|_| Error::Crypto)?,
                    exponent.as_ptr(),
                    ptr::null_mut(),
                )
            } != 1
        {
            return Err(Error::Crypto);
        }

        // SAFETY: This allocates a fresh EVP_PKEY with no aliases.
        let pkey = unsafe { Self::from_raw(EVP_PKEY_new())? };
        // SAFETY: Both pointers are live and uniquely owned. On success,
        // EVP_PKEY_assign takes ownership of `rsa`.
        if unsafe { EVP_PKEY_assign(pkey.as_ptr(), EVP_PKEY_RSA, rsa.as_ptr().cast::<c_void>()) }
            != 1
        {
            return Err(Error::Crypto);
        }

        std::mem::forget(rsa);
        Ok(pkey)
    }

    pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let _errors = ErrorQueueGuard::new();
        let length = der::input_length(der)?;
        let mut cursor = der.as_ptr();

        // SAFETY: `cursor` points to `length` readable bytes. Passing a null
        // output pointer asks AWS-LC to allocate a new PKCS#8 object.
        let info = unsafe {
            PrivateKeyInfo::from_raw(
                d2i_PKCS8_PRIV_KEY_INFO(ptr::null_mut(), &mut cursor, length),
                PKCS8_PRIV_KEY_INFO_free,
            )
        }
        .map_err(|_| Error::InvalidEncoding)?;

        if !der::consumed_all(der, cursor) {
            return Err(Error::InvalidEncoding);
        }

        // SAFETY: `info` is a live PKCS#8 object. AWS-LC returns a new owned
        // EVP_PKEY and does not take ownership of `info`.
        let key = unsafe { Self::from_raw(EVP_PKCS82PKEY(info.as_ptr())) }
            .map_err(|_| Error::InvalidEncoding)?;
        validate_supported_key(key.as_ptr(), true)?;
        Ok(key)
    }

    pub(crate) fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        pem::input(pem, "PRIVATE KEY", Self::from_pkcs8_der)
    }

    pub(crate) fn to_pkcs8_der(&self) -> Result<Vec<u8>> {
        let _errors = ErrorQueueGuard::new();
        // SAFETY: `self` contains a live supported EVP_PKEY. AWS-LC returns a new
        // owned PKCS#8 object.
        let info = unsafe {
            PrivateKeyInfo::from_raw(EVP_PKEY2PKCS8(self.as_ptr()), PKCS8_PRIV_KEY_INFO_free)
        }
        .map_err(|_| Error::Crypto)?;
        der::encode(|output| {
            // SAFETY: `info` remains live for the call, and `output` follows
            // the i2d output-pointer contract.
            unsafe { i2d_PKCS8_PRIV_KEY_INFO(info.as_ptr(), output) }
        })
    }

    pub(crate) fn to_pkcs8_pem(&self) -> Result<String> {
        let _errors = ErrorQueueGuard::new();
        // SAFETY: `self` contains a live supported EVP_PKEY. AWS-LC returns a new
        // owned PKCS#8 object.
        let info = unsafe {
            PrivateKeyInfo::from_raw(EVP_PKEY2PKCS8(self.as_ptr()), PKCS8_PRIV_KEY_INFO_free)
        }
        .map_err(|_| Error::Crypto)?;
        let bio = pem::output()?;

        // SAFETY: `bio` and `info` remain live for the duration of the call.
        if unsafe { PEM_write_bio_PKCS8_PRIV_KEY_INFO(bio.as_ptr(), info.as_ptr()) } != 1 {
            return Err(Error::Crypto);
        }
        pem::string(&bio)
    }

    pub(crate) fn public_key(&self) -> Result<PublicKey> {
        PublicKey::from_spki_der(&self.public_key_der()?)
    }

    pub(crate) fn public_key_der(&self) -> Result<Vec<u8>> {
        encode_public_key(self.as_ptr())
    }

    #[cfg(feature = "pq")]
    pub(crate) fn has_pkcs8_seed(&self) -> bool {
        let _errors = ErrorQueueGuard::new();
        // SAFETY: `self` contains a live EVP_PKEY for the duration of this call.
        if unsafe { EVP_PKEY_id(self.as_ptr()) } == EVP_PKEY_PQDSA {
            let mut length = 0;
            // SAFETY: `self` is a live PQDSA key; a null output buffer queries
            // seed availability without writing any bytes.
            return unsafe {
                EVP_PKEY_get_private_seed(self.as_ptr(), ptr::null_mut(), &mut length)
            } == 1;
        }
        true
    }

    pub(crate) fn algorithm(&self) -> Result<KeyAlgorithm> {
        let _errors = ErrorQueueGuard::new();
        validate_supported_key(self.as_ptr(), true)
    }
}

impl PublicKey {
    pub(crate) fn from_spki_der(der: &[u8]) -> Result<Self> {
        let _errors = ErrorQueueGuard::new();
        let length = der::input_length(der)?;
        let mut cursor = der.as_ptr();

        // SAFETY: `cursor` points to `length` readable bytes. Passing a null
        // output pointer asks AWS-LC to allocate a new EVP_PKEY.
        let key = unsafe { Self::from_raw(d2i_PUBKEY(ptr::null_mut(), &mut cursor, length)) }
            .map_err(|_| Error::InvalidEncoding)?;

        if !der::consumed_all(der, cursor) {
            return Err(Error::InvalidEncoding);
        }

        validate_supported_key(key.as_ptr(), false)?;
        Ok(key)
    }

    pub(crate) fn from_spki_pem(pem: &str) -> Result<Self> {
        pem::input(pem, "PUBLIC KEY", Self::from_spki_der)
    }

    pub(super) unsafe fn from_raw_supported(pointer: *mut aws_lc_sys::EVP_PKEY) -> Result<Self> {
        // SAFETY: The caller transfers one owned EVP_PKEY reference.
        let key = unsafe { Self::from_raw(pointer) }.map_err(|_| Error::InvalidEncoding)?;
        validate_supported_key(key.as_ptr(), false)?;
        Ok(key)
    }

    pub(crate) fn to_spki_der(&self) -> Result<Vec<u8>> {
        encode_public_key(self.as_ptr())
    }

    pub(crate) fn to_spki_pem(&self) -> Result<String> {
        let _errors = ErrorQueueGuard::new();
        let bio = pem::output()?;
        // SAFETY: `bio` and `self` remain live for the duration of the call.
        if unsafe { PEM_write_bio_PUBKEY(bio.as_ptr(), self.as_ptr()) } != 1 {
            return Err(Error::Crypto);
        }
        pem::string(&bio)
    }

    pub(crate) fn algorithm(&self) -> Result<KeyAlgorithm> {
        let _errors = ErrorQueueGuard::new();
        validate_supported_key(self.as_ptr(), false)
    }
}

fn validate_supported_key(
    key: *mut aws_lc_sys::EVP_PKEY,
    require_private: bool,
) -> Result<KeyAlgorithm> {
    // SAFETY: Callers pass a live EVP_PKEY for the duration of this function.
    match unsafe { EVP_PKEY_id(key) } {
        EVP_PKEY_EC => validate_ec(key, require_private),
        #[cfg(feature = "pq")]
        EVP_PKEY_PQDSA => {
            // SAFETY: The type check above establishes that `key` is a live PQDSA EVP_PKEY.
            let parameter_set = ml_dsa_parameter_set(unsafe { EVP_PKEY_pqdsa_get_type(key) })
                .ok_or(Error::UnsupportedAlgorithm)?;
            let mut length = 0;
            // SAFETY: `key` is a live PQDSA key; a null output buffer queries private-key
            // presence without writing any bytes.
            if require_private
                && unsafe { EVP_PKEY_get_raw_private_key(key, ptr::null_mut(), &mut length) } != 1
            {
                return Err(Error::InvalidEncoding);
            }
            Ok(KeyAlgorithm::MlDsa(parameter_set))
        }
        EVP_PKEY_RSA => {
            validate_rsa(key, require_private)?;
            Ok(KeyAlgorithm::RsaPkcs1)
        }
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

#[cfg(feature = "pq")]
pub(super) fn ml_dsa_parameter_set(nid: i32) -> Option<MlDsaParameterSet> {
    match nid {
        NID_MLDSA44 => Some(MlDsaParameterSet::MlDsa44),
        NID_MLDSA65 => Some(MlDsaParameterSet::MlDsa65),
        NID_MLDSA87 => Some(MlDsaParameterSet::MlDsa87),
        _ => None,
    }
}

fn validate_ec(key: *mut aws_lc_sys::EVP_PKEY, require_private: bool) -> Result<KeyAlgorithm> {
    // SAFETY: Callers pass a live EVP_PKEY for the duration of this function.
    if unsafe { EVP_PKEY_id(key) } != EVP_PKEY_EC {
        return Err(Error::UnsupportedAlgorithm);
    }

    // SAFETY: The type check above establishes that this is an EC key. The
    // returned EC_KEY and group are borrowed from `key`.
    let ec_key = unsafe { EVP_PKEY_get0_EC_KEY(key) };
    if ec_key.is_null() {
        return Err(Error::Crypto);
    }
    // SAFETY: `ec_key` is live and borrowed from `key`.
    let group = unsafe { EC_KEY_get0_group(ec_key) };
    if group.is_null() {
        return Err(Error::Crypto);
    }
    // SAFETY: `group` is live and borrowed from `ec_key`.
    let curve = unsafe { EC_GROUP_get_curve_name(group) };
    let algorithm = if curve == NID_X9_62_prime256v1 {
        KeyAlgorithm::EcdsaP256Sha256
    } else if curve == NID_secp384r1 {
        KeyAlgorithm::EcdsaP384Sha384
    } else if curve == NID_secp521r1 {
        KeyAlgorithm::EcdsaP521Sha512
    } else {
        return Err(Error::UnsupportedAlgorithm);
    };
    // SAFETY: `ec_key` is live and borrowed from `key`.
    if require_private && unsafe { EC_KEY_get0_private_key(ec_key) }.is_null() {
        return Err(Error::InvalidEncoding);
    }

    Ok(algorithm)
}

fn validate_rsa(key: *mut aws_lc_sys::EVP_PKEY, require_private: bool) -> Result<()> {
    // SAFETY: The caller has established that `key` is a live RSA EVP_PKEY.
    let rsa = unsafe { EVP_PKEY_get0_RSA(key) };
    if rsa.is_null() {
        return Err(Error::Crypto);
    }
    let mut modulus = ptr::null();
    let mut public_exponent = ptr::null();
    let mut private_exponent = ptr::null();
    // SAFETY: `rsa` is live. The returned values borrow from `rsa`.
    unsafe {
        RSA_get0_key(
            rsa,
            &mut modulus,
            &mut public_exponent,
            &mut private_exponent,
        );
    };
    if modulus.is_null() || public_exponent.is_null() {
        return Err(Error::InvalidEncoding);
    }
    // SAFETY: `rsa` and `public_exponent` are live and borrowed from `key`.
    if unsafe { RSA_bits(rsa) } < MIN_RSA_BITS
        || unsafe { BN_get_word(public_exponent) }
            != aws_lc_sys::BN_ULONG::try_from(RSA_F4).map_err(|_| Error::Crypto)?
    {
        return Err(Error::UnsupportedAlgorithm);
    }
    if require_private && private_exponent.is_null() {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}

fn encode_public_key(key: *mut aws_lc_sys::EVP_PKEY) -> Result<Vec<u8>> {
    der::encode(|output| {
        // SAFETY: The caller holds `key` live for this call, and `output`
        // follows the i2d output-pointer contract.
        unsafe { i2d_PUBKEY(key, output) }
    })
}

#[cfg(test)]
mod tests {
    use crate::ffi::pkey::KeyAlgorithm;
    use crate::ffi::{Error, PrivateKey, PublicKey};

    #[test]
    fn p521_keys_round_trip() {
        assert_key_round_trip(
            &PrivateKey::generate_p521().unwrap(),
            KeyAlgorithm::EcdsaP521Sha512,
        );
    }

    #[test]
    fn rejects_unsupported_ec_curves() {
        let key = PrivateKey::generate_ec(aws_lc_sys::NID_secp224r1).unwrap();
        assert!(matches!(
            PublicKey::from_spki_der(&key.public_key_der().unwrap()),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            PrivateKey::from_pkcs8_pem(&key.to_pkcs8_pem().unwrap()),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    #[cfg(not(feature = "pq"))]
    #[test]
    fn rejects_ml_dsa_keys_without_pq_feature() {
        let key = generate_raw_mldsa44();
        assert!(matches!(
            PublicKey::from_spki_der(&key.public_key_der().unwrap()),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            PrivateKey::from_pkcs8_pem(&key.to_pkcs8_pem().unwrap()),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    #[cfg(not(feature = "pq"))]
    fn generate_raw_mldsa44() -> PrivateKey {
        let context = unsafe {
            super::Owned::from_raw(
                aws_lc_sys::EVP_PKEY_CTX_new_id(aws_lc_sys::EVP_PKEY_PQDSA, std::ptr::null_mut()),
                aws_lc_sys::EVP_PKEY_CTX_free,
            )
            .unwrap()
        };
        let mut raw = std::ptr::null_mut();
        unsafe {
            assert_eq!(aws_lc_sys::EVP_PKEY_keygen_init(context.as_ptr()), 1);
            assert_eq!(
                aws_lc_sys::EVP_PKEY_CTX_pqdsa_set_params(
                    context.as_ptr(),
                    aws_lc_sys::NID_MLDSA44
                ),
                1
            );
            assert_eq!(aws_lc_sys::EVP_PKEY_keygen(context.as_ptr(), &mut raw), 1);
            PrivateKey::from_raw(raw).unwrap()
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn ml_dsa_keys_round_trip() {
        use crate::MlDsaParameterSet::{MlDsa44, MlDsa65, MlDsa87};

        for parameter_set in [MlDsa44, MlDsa65, MlDsa87] {
            assert_key_round_trip(
                &PrivateKey::generate_ml_dsa(parameter_set).unwrap(),
                KeyAlgorithm::MlDsa(parameter_set),
            );
        }
    }

    #[cfg(feature = "pq")]
    #[test]
    fn expanded_key_only_ml_dsa_imports_signs_and_rejects_pkcs8_export() {
        use crate::MlDsaParameterSet::MlDsa44;

        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if let Ok(len) = u8::try_from(body.len()) {
                if len >= 0x80 {
                    out.push(0x81);
                }
                out.push(len);
            } else {
                out.push(0x82);
                out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            }
            out.extend_from_slice(body);
            out
        }

        let generated = PrivateKey::generate_ml_dsa(MlDsa44).unwrap();
        let mut raw_len = 0;
        // SAFETY: `generated` is a live ML-DSA-44 private key.
        let raw_private = unsafe {
            assert_eq!(
                aws_lc_sys::EVP_PKEY_get_raw_private_key(
                    generated.as_ptr(),
                    std::ptr::null_mut(),
                    &mut raw_len
                ),
                1
            );
            let mut buffer = vec![0u8; raw_len];
            assert_eq!(
                aws_lc_sys::EVP_PKEY_get_raw_private_key(
                    generated.as_ptr(),
                    buffer.as_mut_ptr(),
                    &mut raw_len
                ),
                1
            );
            buffer
        };

        // RFC 9881 Case 2 (`expandedKey` OCTET STRING) PKCS#8 for ML-DSA-44.
        let oid_mldsa44 = [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ];
        let mut body = vec![0x02, 0x01, 0x00];
        body.extend_from_slice(&der_tlv(0x30, &oid_mldsa44));
        body.extend_from_slice(&der_tlv(0x04, &der_tlv(0x04, &raw_private)));
        let expanded_pkcs8 = der_tlv(0x30, &body);

        let imported = crate::PrivateKey::from_pkcs8_der(&expanded_pkcs8).unwrap();
        assert_eq!(
            imported.algorithm(),
            crate::SignatureAlgorithm::MlDsa(MlDsa44)
        );
        assert_eq!(
            imported.public_key().unwrap().as_spki_der(),
            generated.public_key_der().unwrap()
        );
        let request = crate::CertificateSigningRequest::builder()
            .build(&imported)
            .unwrap();
        assert_eq!(
            crate::CertificateSigningRequest::from_der(request.as_der())
                .unwrap()
                .public_key()
                .unwrap(),
            imported.public_key().unwrap()
        );
        assert!(matches!(
            imported.to_pkcs8_der(),
            Err(crate::Error::Unsupported { .. })
        ));
        assert!(matches!(
            imported.to_pkcs8_pem(),
            Err(crate::Error::Unsupported { .. })
        ));
        #[cfg(feature = "jose4rs")]
        assert!(matches!(
            imported.to_jose_jwk(),
            Err(crate::Error::Unsupported { .. })
        ));
        assert_eq!(unsafe { aws_lc_sys::ERR_peek_error() }, 0);
    }

    fn assert_key_round_trip(key: &PrivateKey, algorithm: KeyAlgorithm) {
        let spki = key.public_key_der().unwrap();
        let public_key = PublicKey::from_spki_der(&spki).unwrap();
        assert_eq!(public_key.algorithm().unwrap(), algorithm);
        for parsed in [
            PrivateKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap()).unwrap(),
            PrivateKey::from_pkcs8_pem(&key.to_pkcs8_pem().unwrap()).unwrap(),
        ] {
            assert_eq!(parsed.algorithm().unwrap(), algorithm);
            assert_eq!(parsed.public_key_der().unwrap(), spki);
        }
    }

    #[test]
    fn generates_p256_private_key() {
        let _key = PrivateKey::generate_p256().expect("P-256 key generation should succeed");
    }

    #[test]
    fn generates_supported_rsa_private_keys() {
        for bits in [2048, 3072, 4096] {
            let key = PrivateKey::generate_rsa(bits).expect("RSA key generation should succeed");
            assert_eq!(key.algorithm().unwrap(), KeyAlgorithm::RsaPkcs1);
            // SAFETY: `key` is a live RSA key for the duration of these calls.
            let rsa = unsafe { aws_lc_sys::EVP_PKEY_get0_RSA(key.as_ptr()) };
            assert!(!rsa.is_null());
            assert_eq!(unsafe { aws_lc_sys::RSA_bits(rsa) }, bits);
        }
    }

    #[test]
    fn round_trips_strict_key_encodings() {
        let key = PrivateKey::generate_p256().expect("P-256 key generation should succeed");
        let expected_public_der = key.public_key_der().unwrap();

        let private_der = key.to_pkcs8_der().expect("PKCS#8 encoding should succeed");
        let parsed_private =
            PrivateKey::from_pkcs8_der(&private_der).expect("PKCS#8 parsing should succeed");

        let public_der = parsed_private
            .public_key_der()
            .expect("SPKI encoding should succeed");
        assert_eq!(public_der, expected_public_der);
        let public = PublicKey::from_spki_der(&public_der).expect("SPKI parsing should succeed");
        assert_eq!(
            public
                .to_spki_der()
                .expect("SPKI re-encoding should succeed"),
            public_der
        );

        let private_pem = key
            .to_pkcs8_pem()
            .expect("PKCS#8 PEM encoding should succeed");
        let parsed_private =
            PrivateKey::from_pkcs8_pem(&private_pem).expect("PKCS#8 PEM parsing should succeed");
        assert_eq!(
            parsed_private.public_key_der().unwrap(),
            expected_public_der
        );

        let public_pem = public
            .to_spki_pem()
            .expect("SPKI PEM encoding should succeed");
        let parsed_public =
            PublicKey::from_spki_pem(&public_pem).expect("SPKI PEM parsing should succeed");
        assert_eq!(parsed_public.to_spki_der().unwrap(), expected_public_der);
    }

    #[test]
    fn round_trips_rsa_key_encodings() {
        let key = PrivateKey::generate_rsa(2048).expect("RSA key generation should succeed");
        let expected_public_der = key.public_key_der().unwrap();
        let private_der = key.to_pkcs8_der().expect("PKCS#8 encoding should succeed");
        let parsed_private = PrivateKey::from_pkcs8_der(&private_der).unwrap();
        assert_eq!(parsed_private.algorithm().unwrap(), KeyAlgorithm::RsaPkcs1);

        let public_der = parsed_private.public_key_der().unwrap();
        assert_eq!(public_der, expected_public_der);
        let public = PublicKey::from_spki_der(&public_der).unwrap();
        assert_eq!(public.algorithm().unwrap(), KeyAlgorithm::RsaPkcs1);
        assert_eq!(public.to_spki_der().unwrap(), expected_public_der);

        let private_pem = key.to_pkcs8_pem().unwrap();
        let parsed_private = PrivateKey::from_pkcs8_pem(&private_pem).unwrap();
        assert_eq!(
            parsed_private.public_key_der().unwrap(),
            expected_public_der
        );
        let public_pem = public.to_spki_pem().unwrap();
        let parsed_public = PublicKey::from_spki_pem(&public_pem).unwrap();
        assert_eq!(parsed_public.to_spki_der().unwrap(), expected_public_der);
    }

    #[test]
    fn rejects_small_rsa_keys() {
        let key = PrivateKey::generate_rsa(1024).expect("test key generation should succeed");
        let private_der = key.to_pkcs8_der().unwrap();
        let public_der = key.public_key_der().unwrap();

        assert!(matches!(
            PrivateKey::from_pkcs8_der(&private_der),
            Err(Error::UnsupportedAlgorithm)
        ));
        assert!(matches!(
            PublicKey::from_spki_der(&public_der),
            Err(Error::UnsupportedAlgorithm)
        ));
    }

    #[test]
    fn rejects_trailing_der_data() {
        let key = PrivateKey::generate_p256().expect("P-256 key generation should succeed");

        let mut private_der = key.to_pkcs8_der().expect("PKCS#8 encoding should succeed");
        private_der.push(0);
        assert!(matches!(
            PrivateKey::from_pkcs8_der(&private_der),
            Err(Error::InvalidEncoding)
        ));

        let mut public_der = key.public_key_der().expect("SPKI encoding should succeed");
        public_der.push(0);
        assert!(matches!(
            PublicKey::from_spki_der(&public_der),
            Err(Error::InvalidEncoding)
        ));
    }

    #[test]
    fn rejects_wrong_or_ambiguous_pem_envelopes() {
        let key = PrivateKey::generate_p256().expect("P-256 key generation should succeed");
        let private_pem = key
            .to_pkcs8_pem()
            .expect("PKCS#8 PEM encoding should succeed");
        let public_pem = key.public_key().unwrap().to_spki_pem().unwrap();

        assert!(matches!(
            PrivateKey::from_pkcs8_pem(&public_pem),
            Err(Error::InvalidEncoding)
        ));
        assert!(matches!(
            PrivateKey::from_pkcs8_pem(&format!("{private_pem}{private_pem}")),
            Err(Error::InvalidEncoding)
        ));
    }
}
