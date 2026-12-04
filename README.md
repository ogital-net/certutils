# certutils

[![crates.io](https://img.shields.io/crates/v/certutils.svg)](https://crates.io/crates/certutils)
[![docs.rs](https://docs.rs/certutils/badge.svg)](https://docs.rs/certutils)
[![license](https://img.shields.io/badge/license-BSD--2--Clause-blue.svg)](https://github.com/ogital-net/certutils/blob/main/LICENSE)

High-level X.509 certificate utilities backed by AWS-LC.

Key generation requires an explicit algorithm and, for RSA or ML-DSA, an
explicit modulus size or parameter set. Supported keys can be imported and
exported as unencrypted PKCS#8.

| Signing key | Signature used for certificates and CSRs |
| --- | --- |
| ECDSA P-256, P-384, or P-521 | ECDSA with SHA-256, SHA-384, or SHA-512, respectively |
| RSA 2048, 3072, or 4096 bits | RSA PKCS#1 v1.5 with explicitly selected SHA-256 or SHA-384 |
| ML-DSA-44, ML-DSA-65, or ML-DSA-87 (`pq` feature) | Pure ML-DSA with the selected parameter set |

## Optional features

The `pq` feature enables ML-DSA key generation, import, signing, and verification
for conventional X.509 certificates and PKCS#10 CSRs. It does not add Merkle Tree
Certificates, ACME, or TLS handshakes. TLS peers must support ML-DSA to use
these certificates.

Use `jose4rs` for JWK conversion. Enabling both `pq` and `jose4rs` adds ML-DSA
JWK conversion.

## Migrating from 0.2

Replace `PrivateKey::generate()` with an explicit generator such as
`PrivateKey::generate_p256()` to preserve the previous behavior. Replace
`generate_self_signed()` with explicit key generation followed by
`CertificateBuilder::self_signed(&key)`. The builder returns the certificate;
the caller retains the key.

When signing with RSA, set `.rsa_signature_hash(RsaSignatureHash::Sha256)` on
the builder to preserve the previous behavior. RSA keys now report
`SignatureAlgorithm::RsaPkcs1` rather than `SignatureAlgorithm::RsaPkcs1Sha256`.

## Minimum supported Rust version

The core crate, including `pq`, supports Rust 1.71 and newer. The `jose4rs`
feature requires Rust 1.88, matching `jose4rs`.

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
    let authority_key = PrivateKey::generate_p384()?;
    let authority = Certificate::builder(
        DistinguishedName::builder().common_name("Example CA").build()?,
        validity,
        CertificateProfile::CertificateAuthority { path_length: Some(0) },
    )
    .self_signed(&authority_key)?;
    let server_key = PrivateKey::generate_p384()?;
    let server = Certificate::builder(
        DistinguishedName::builder().common_name("localhost").build()?,
        validity,
        CertificateProfile::Server,
    )
    .dns_name(DnsName::new("localhost")?)
    .signed_by(&server_key.public_key()?, &authority, &authority_key)?;
    let options = VerificationOptions::new(VerificationPurpose::TlsServer)
        .subject(SubjectAltName::Dns(DnsName::new("localhost")?));
    let verifier = CertificateVerifier::new([authority]);
    verifier.verify(&server, &[], &options)?;
    Ok(())
}
```

## Example

```rust
use certutils::{CertificateSigningRequest, DistinguishedName, DnsName, PrivateKey};

fn main() -> certutils::Result<()> {
    let key = PrivateKey::generate_p384()?;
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

## RSA signing

Choose SHA-256 or SHA-384 on the builder for each RSA signature. The hash is
not part of the key, so the same choice applies to generated and imported
keys. For CA-issued certificates, this option applies to the issuer's key,
not the subject's key.

```rust
use certutils::{CertificateSigningRequest, DnsName, PrivateKey, RsaKeySize, RsaSignatureHash};

fn main() -> certutils::Result<()> {
    let key = PrivateKey::generate_rsa(RsaKeySize::Bits3072)?;
    let _csr = CertificateSigningRequest::builder()
        .dns_name(DnsName::new("example.com")?)
        .rsa_signature_hash(RsaSignatureHash::Sha384)
        .build(&key)?;
    Ok(())
}
```

## Self-signed development certificate

```rust
use std::time::{Duration, SystemTime};
use certutils::{Certificate, CertificateProfile, DistinguishedName, DnsName, PrivateKey, Validity};

fn main() -> certutils::Result<()> {
    let now = SystemTime::now();
    let validity = Validity::new(now, now + Duration::from_secs(24 * 60 * 60))?;
    let subject = DistinguishedName::builder()
        .common_name("localhost")
        .build()?;
    let key = PrivateKey::generate_p256()?;
    let certificate = Certificate::builder(subject, validity, CertificateProfile::Server)
        .dns_name(DnsName::new("localhost")?)
        .self_signed(&key)?;

    let _certificate_pem = certificate.to_pem()?;
    let _private_key_pem = key.to_pkcs8_pem()?;
    Ok(())
}
```

[`VerificationOptions::new`]: https://docs.rs/certutils/latest/certutils/struct.VerificationOptions.html#method.new
[`VerificationPurpose`]: https://docs.rs/certutils/latest/certutils/enum.VerificationPurpose.html

## License

BSD-2-Clause. See [LICENSE](https://github.com/ogital-net/certutils/blob/main/LICENSE).
