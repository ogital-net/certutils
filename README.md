# certutils

[![crates.io](https://img.shields.io/crates/v/certutils.svg)](https://crates.io/crates/certutils)
[![docs.rs](https://docs.rs/certutils/badge.svg)](https://docs.rs/certutils)
[![license](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](https://github.com/ogital-net/certutils/blob/main/LICENSE)

High-level X.509 certificate utilities backed by AWS-LC.

Certificates and requests use SHA-256 signatures with P-256 and RSA signing
keys, and SHA-384 signatures with P-384 signing keys. All three key types
support generation and unencrypted PKCS#8 import and export. When reading,
the crate accepts ECDSA and RSA PKCS#1 v1.5 signatures with SHA-256 or SHA-384.

`PrivateKey::generate()` and `CertificateBuilder::generate_self_signed()`
default to P-256. To create a P-384 root CA, generate the key with
`PrivateKey::generate_p384()` and pass it to `CertificateBuilder::self_signed()`
with a `CertificateProfile::CertificateAuthority` profile.

## Minimum supported Rust version

The core crate supports Rust 1.71 and newer. The optional `jose4rs` feature
currently requires Rust 1.88, matching `jose4rs` 0.7.

## Verification policy

[`VerificationOptions::new`] requires an explicit [`VerificationPurpose`].
Use `TlsServer` or `TlsClient` for TLS certificate validation. `ChainOnly`
deliberately omits endpoint key usage and EKU checks and is not a TLS
authentication policy. TLS server verification also requires an expected
DNS name or IP address. An absent EKU extension is unconstrained; a present
EKU must permit the selected purpose, including in untrusted intermediates.

No mode performs a TLS handshake, revocation or certificate-transparency
checks, network fetching, or application authorization. Prefer the TLS
implementation's certificate verifier when integrating a TLS connection.

```rust
use std::time::{Duration, SystemTime};
use certutils::{
    Certificate, CertificateProfile, CertificateVerifier, DistinguishedName,
    DnsName, PrivateKey, SubjectAltName, Validity, VerificationOptions, VerificationPurpose,
};

fn main() -> certutils::Result<()> {
    let now = SystemTime::now();
    let validity = Validity::new(now, now + Duration::from_secs(3600))?;
    let authority = Certificate::builder(
        DistinguishedName::builder().common_name("Example CA").build()?,
        validity,
        CertificateProfile::CertificateAuthority { path_length: Some(0) },
    )
    .generate_self_signed()?;
    let server_key = PrivateKey::generate()?;
    let server = Certificate::builder(
        DistinguishedName::builder().common_name("localhost").build()?,
        validity,
        CertificateProfile::Server,
    )
    .dns_name(DnsName::new("localhost")?)
    .signed_by(&server_key.public_key()?, authority.certificate(), authority.private_key())?;
    let options = VerificationOptions::new(VerificationPurpose::TlsServer)
        .subject(SubjectAltName::Dns(DnsName::new("localhost")?));
    let verifier = CertificateVerifier::new([authority.certificate().clone()]);
    verifier.verify(&server, &[], &options)?;
    Ok(())
}
```

## Example

```rust
use certutils::{CertificateSigningRequest, DistinguishedName, DnsName, PrivateKey};

fn main() -> certutils::Result<()> {
    let key = PrivateKey::generate()?;
    let subject = DistinguishedName::builder()
        .common_name("example.com")
        .build()?;
    let dns_name = DnsName::new("example.com")?;
    let csr = CertificateSigningRequest::builder()
        .subject(subject)
        .dns_name(dns_name)
        .build(&key)?;

    let _csr_der = csr.as_der();
    Ok(())
}
```

## Multi-tier private CA

Run `cargo run --example private_ca` to create a P-384 root, a P-384 issuing CA,
and a P-256 workload certificate. The root permits one intermediate tier; the
issuing CA cannot issue further CAs. Both issuance steps parse signed PEM CSRs,
but the issuer chooses the subject, SANs, validity, and profile rather than
copying the request's extensions. New certificates include subject key
identifiers, and CA-issued certificates also include authority key identifiers.

The example verifies the workload certificate for TLS server and client use and
writes only public PEMs to stdout, in leaf, issuing CA, root order. For TLS,
serve the leaf and issuing CA and distribute the root separately as a trust
anchor. The example runs in memory in one process; in production keep the root
key offline, keep private keys with their owners, and transfer only CSRs and
public certificates between roles.

The API supports this fixed hierarchy, but callers still enforce issuance
policy. `signed_by` checks issuer capability and key matching. It does not
enforce issuer validity or ensure the child's validity fits within the issuer's.
Issuance takes an approved template and the CSR public key separately. CSR
inspection does not expose requested CA constraints or key usages, and there
is no helper that binds a verified CSR to an approved issuance template.

A configured chain can be serialized as PEM. Verification does not return the
selected chain, and the library does not publish or check CRLs or OCSP.

## RSA key generation

Generated RSA keys use PKCS#1 v1.5 signatures with SHA-256.

```rust
use certutils::{CertificateSigningRequest, DnsName, PrivateKey, RsaKeySize};

fn main() -> certutils::Result<()> {
    let key = PrivateKey::generate_rsa(RsaKeySize::Bits2048)?;
    let _csr = CertificateSigningRequest::builder()
        .dns_name(DnsName::new("example.com")?)
        .build(&key)?;
    Ok(())
}
```

## Self-signed development certificate

```rust
use std::time::{Duration, SystemTime};
use certutils::{Certificate, CertificateProfile, DistinguishedName, DnsName, Validity};

fn main() -> certutils::Result<()> {
    let now = SystemTime::now();
    let validity = Validity::new(now, now + Duration::from_secs(24 * 60 * 60))?;
    let subject = DistinguishedName::builder()
        .common_name("localhost")
        .build()?;
    let identity = Certificate::builder(subject, validity, CertificateProfile::Server)
        .dns_name(DnsName::new("localhost")?)
        .generate_self_signed()?;

    let _certificate_pem = identity.certificate().to_pem()?;
    let _private_key_pem = identity.private_key().to_pkcs8_pem()?;
    Ok(())
}
```

[`VerificationOptions::new`]: https://docs.rs/certutils/latest/certutils/struct.VerificationOptions.html#method.new
[`VerificationPurpose`]: https://docs.rs/certutils/latest/certutils/enum.VerificationPurpose.html

## License

BSD-2-Clause. See [LICENSE](https://github.com/ogital-net/certutils/blob/main/LICENSE).
