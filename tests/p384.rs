//! P-384 issuance and interoperability tests.
//! The non-production LibreSSL fixture contains no private keys and needs no network.
//! The named-curve P-256 leaf, P-384 intermediate, and P-384 root are signed
//! with SHA-384.

use std::time::{Duration, UNIX_EPOCH};

use certutils::{
    Certificate, CertificateProfile, CertificateVerifier, DistinguishedName, DnsName, Error,
    PrivateKey, PublicKey, SignatureAlgorithm, SubjectAltName, Validity, VerificationOptions,
    VerificationPurpose,
};

fn chain() -> [Certificate; 3] {
    Certificate::from_pem_chain(include_str!("fixtures/p384-chain.pem"))
        .unwrap()
        .try_into()
        .unwrap()
}

fn verification_options(leaf: &Certificate) -> VerificationOptions {
    VerificationOptions::new(VerificationPurpose::TlsServer)
        .at_time(leaf.validity().unwrap().not_before() + Duration::from_secs(60))
        .subject(SubjectAltName::Dns(
            DnsName::new("service.example.test").unwrap(),
        ))
}

#[test]
fn issues_and_verifies_a_chain_with_a_generated_p384_root() {
    let root_key = PrivateKey::generate_p384().unwrap();
    let root_public = root_key.public_key().unwrap();
    assert_eq!(root_key.algorithm(), SignatureAlgorithm::EcdsaP384Sha384);
    assert_eq!(root_public.algorithm(), SignatureAlgorithm::EcdsaP384Sha384);
    let imported_der = PrivateKey::from_pkcs8_der(&root_key.to_pkcs8_der().unwrap()).unwrap();
    let imported_pem = PrivateKey::from_pkcs8_pem(&root_key.to_pkcs8_pem().unwrap()).unwrap();
    for imported in [&imported_der, &imported_pem] {
        assert_eq!(imported.algorithm(), SignatureAlgorithm::EcdsaP384Sha384);
        assert_eq!(imported.public_key().unwrap(), root_public);
    }
    let root_key = imported_pem;

    let not_before = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let validity = Validity::new(not_before, not_before + Duration::from_secs(3600)).unwrap();
    let subject = |name| {
        DistinguishedName::builder()
            .common_name(name)
            .build()
            .unwrap()
    };
    let root = Certificate::builder(
        subject("Root"),
        validity,
        CertificateProfile::CertificateAuthority {
            path_length: Some(1),
        },
    )
    .self_signed(&root_key)
    .unwrap();
    let intermediate_key = PrivateKey::generate_p256().unwrap();
    let intermediate = Certificate::builder(
        subject("Issuing CA"),
        validity,
        CertificateProfile::CertificateAuthority {
            path_length: Some(0),
        },
    )
    .signed_by(&intermediate_key.public_key().unwrap(), &root, &root_key)
    .unwrap();
    let leaf = Certificate::builder(subject("Service"), validity, CertificateProfile::Server)
        .dns_name(DnsName::new("service.example.test").unwrap())
        .signed_by(
            &PrivateKey::generate_p256().unwrap().public_key().unwrap(),
            &intermediate,
            &intermediate_key,
        )
        .unwrap();

    CertificateVerifier::new([root])
        .verify(&leaf, &[intermediate], &verification_options(&leaf))
        .unwrap();
}

#[test]
fn parses_and_verifies_p384_ca_chain() {
    let certificates = chain();
    let pem = Certificate::certificates_to_pem(&certificates).unwrap();
    assert_eq!(
        Certificate::from_pem_chain(&pem).unwrap().as_slice(),
        &certificates
    );
    let [leaf, intermediate, root] = certificates;
    assert_eq!(
        leaf.public_key().unwrap().algorithm(),
        SignatureAlgorithm::EcdsaP256Sha256
    );
    let intermediate_key = intermediate.public_key().unwrap();
    let root_key = root.public_key().unwrap();
    assert_eq!(
        intermediate_key.algorithm(),
        SignatureAlgorithm::EcdsaP384Sha384
    );
    assert_eq!(root_key.algorithm(), SignatureAlgorithm::EcdsaP384Sha384);
    leaf.verify_signature(&intermediate_key).unwrap();
    intermediate.verify_signature(&root_key).unwrap();
    root.verify_signature(&root_key).unwrap();
    assert!(matches!(
        leaf.verify_signature(&root_key),
        Err(Error::Verification)
    ));

    let options = verification_options(&leaf);
    let verifier = CertificateVerifier::new([root]);
    verifier.verify(&leaf, &[intermediate], &options).unwrap();
    assert!(matches!(
        verifier.verify(&leaf, &[], &options),
        Err(Error::Verification)
    ));
}

#[test]
fn p384_public_keys_round_trip() {
    let [_, intermediate, root] = chain();
    for certificate in [intermediate, root] {
        let key = certificate.public_key().unwrap();
        assert_eq!(certificate.details().unwrap().public_key(), &key);
        assert_eq!(PublicKey::from_spki_der(key.as_spki_der()).unwrap(), key);
        assert_eq!(
            PublicKey::from_spki_pem(&key.to_spki_pem().unwrap()).unwrap(),
            key
        );
        assert_eq!(
            Certificate::from_der(certificate.as_der()).unwrap(),
            certificate
        );
    }
}

#[test]
fn rejects_tampered_p384_signature() {
    let [leaf, intermediate, root] = chain();
    let options = verification_options(&leaf);
    let mut der = leaf.as_der().to_vec();
    *der.last_mut().unwrap() ^= 1;
    let tampered = Certificate::from_der(&der).unwrap();
    assert!(matches!(
        tampered.verify_signature(&intermediate.public_key().unwrap()),
        Err(Error::Verification)
    ));
    assert!(matches!(
        CertificateVerifier::new([root]).verify(&tampered, &[intermediate], &options),
        Err(Error::Verification)
    ));
}

#[cfg(feature = "jose4rs")]
#[test]
fn p384_public_keys_round_trip_through_jwk() {
    let [_, intermediate, _] = chain();
    let key = intermediate.public_key().unwrap();
    let jwk = key.to_jose_jwk().unwrap();
    assert!(jwk.to_pkcs8_der().is_none());
    assert_eq!(PublicKey::from_jose_jwk(&jwk).unwrap(), key);
}
