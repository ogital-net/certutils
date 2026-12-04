use std::time::{Duration, SystemTime};

use certutils::{
    Certificate, CertificateProfile, DistinguishedName, DnsName, PrivateKey, Validity,
};

fn main() -> certutils::Result<()> {
    let now = SystemTime::now();
    let validity = Validity::new(now, now + Duration::from_secs(24 * 60 * 60))?;
    let subject = DistinguishedName::builder()
        .common_name("localhost")
        .organization("Local Development")
        .build()?;

    let key = PrivateKey::generate_p256()?;
    let certificate = Certificate::builder(subject, validity, CertificateProfile::Server)
        .dns_name(DnsName::new("localhost")?)
        .ip_address("127.0.0.1".parse().expect("valid IP address"))
        .self_signed(&key)?;

    certificate.verify_signature(&key.public_key()?)?;
    println!("{}", certificate.to_pem()?);
    Ok(())
}
