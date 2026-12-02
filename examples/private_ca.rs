use std::time::{Duration, SystemTime};

use certutils::{
    Certificate, CertificateProfile, CertificateSigningRequest, CertificateVerifier,
    DistinguishedName, DnsName, PrivateKey, SubjectAltName, Validity, VerificationOptions,
    VerificationPurpose,
};

fn subject(common_name: &str) -> certutils::Result<DistinguishedName> {
    DistinguishedName::builder()
        .common_name(common_name)
        .build()
}

fn sign_issuing_ca(
    csr_pem: &str,
    root_validity: Validity,
    issuer_validity: Validity,
) -> certutils::Result<(Certificate, Certificate)> {
    let root_key = PrivateKey::generate_p384()?;
    let root = Certificate::builder(
        subject("Example Offline Root")?,
        root_validity,
        CertificateProfile::CertificateAuthority {
            path_length: Some(1),
        },
    )
    .self_signed(&root_key)?;

    let csr = CertificateSigningRequest::from_pem(csr_pem)?;
    let issuer = Certificate::builder(
        subject("Example Issuing CA")?,
        issuer_validity,
        CertificateProfile::CertificateAuthority {
            path_length: Some(0),
        },
    )
    .signed_by(&csr.public_key()?, &root, &root_key)?;
    Ok((root, issuer))
}

fn main() -> certutils::Result<()> {
    let now = SystemTime::now();
    let day = Duration::from_secs(24 * 60 * 60);
    let root_validity = Validity::new(now, now + 365 * day)?;
    let issuer_validity = Validity::new(now, now + 90 * day)?;
    let leaf_validity = Validity::new(now, now + 7 * day)?;

    let issuer_key = PrivateKey::generate_p384()?;
    let issuer_csr = CertificateSigningRequest::builder()
        .subject(subject("Example Issuing CA")?)
        .certificate_authority(Some(0))
        .build(&issuer_key)?;
    let (root_cert, issuer_cert) =
        sign_issuing_ca(&issuer_csr.to_pem()?, root_validity, issuer_validity)?;

    let service_key = PrivateKey::generate_p256()?;
    let service_csr = CertificateSigningRequest::builder()
        .dns_name(DnsName::new("service.example.test")?)
        .build(&service_key)?;
    let request = CertificateSigningRequest::from_pem(&service_csr.to_pem()?)?;
    let approved_name = DnsName::new("service.example.test")?;
    let service_cert = Certificate::builder(
        subject(approved_name.as_str())?,
        leaf_validity,
        CertificateProfile::ServerAndClient,
    )
    .dns_name(approved_name.clone())
    .signed_by(&request.public_key()?, &issuer_cert, &issuer_key)?;

    let verifier = CertificateVerifier::new([root_cert.clone()]);
    let server = VerificationOptions::new(VerificationPurpose::TlsServer)
        .at_time(now)
        .subject(SubjectAltName::Dns(approved_name));
    let client = VerificationOptions::new(VerificationPurpose::TlsClient).at_time(now);
    let intermediates = std::slice::from_ref(&issuer_cert);
    verifier.verify(&service_cert, intermediates, &server)?;
    verifier.verify(&service_cert, intermediates, &client)?;

    print!(
        "{}",
        Certificate::certificates_to_pem(&[service_cert, issuer_cert, root_cert])?
    );
    Ok(())
}
