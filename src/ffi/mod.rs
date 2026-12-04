//! Private ownership and operation wrappers for AWS-LC.
//!
//! No raw AWS-LC pointer crosses this module boundary. Public modules consume
//! the safe operations defined here instead of calling `aws-lc-sys` directly.

use std::marker::PhantomData;

use aws_lc_sys::{ERR_clear_error, ERR_peek_error};

mod der;
mod name;
mod owned;
mod pem;
mod pkey;
pub(crate) mod verify;
pub(crate) mod x509;

pub(crate) type Certificate = owned::Certificate;
pub(crate) type CertificateRequest = owned::CertificateRequest;
pub(crate) type DistinguishedName = owned::DistinguishedName;
pub(crate) use name::NameEntry;
pub(crate) type NameAttribute = name::NameAttribute;
pub(crate) use pkey::KeyAlgorithm;
pub(crate) type PrivateKey = owned::PrivateKey;
pub(crate) type PublicKey = owned::PublicKey;
pub(crate) type SubjectAlternativeName = name::SubjectAlternativeName;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Allocation,
    Crypto,
    InvalidEncoding,
    InvalidRsaSignatureHash(&'static str),
    UnsupportedAlgorithm,
    UnsupportedNameAttribute,
    UnsupportedSubjectAltName,
    Verification,
}

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// Discards AWS-LC diagnostics when the thread's queue was empty on entry.
/// A pre-existing queue is left to its caller; AWS-LC itself may still modify it.
struct ErrorQueueGuard {
    was_empty: bool,
    _thread_bound: PhantomData<*mut ()>,
}

impl ErrorQueueGuard {
    fn new() -> Self {
        Self {
            was_empty: unsafe { ERR_peek_error() } == 0,
            _thread_bound: PhantomData,
        }
    }
}

impl Drop for ErrorQueueGuard {
    fn drop(&mut self) {
        if self.was_empty && unsafe { ERR_peek_error() } != 0 {
            unsafe { ERR_clear_error() };
        }
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_sys::{
        ERR_clear_error, ERR_peek_error, ERR_pop_to_mark, ERR_put_error, ERR_set_mark,
    };

    use super::{Certificate, CertificateRequest, PrivateKey, PublicKey};

    #[test]
    fn parse_failures_do_not_leave_errors_on_a_clean_queue() {
        assert!(Certificate::from_der(&[]).is_err());
        assert_eq!(unsafe { ERR_peek_error() }, 0);
        assert!(CertificateRequest::from_der(&[]).is_err());
        assert_eq!(unsafe { ERR_peek_error() }, 0);
        assert!(PrivateKey::from_pkcs8_der(&[]).is_err());
        assert_eq!(unsafe { ERR_peek_error() }, 0);
        assert!(PublicKey::from_spki_der(&[]).is_err());
        assert_eq!(unsafe { ERR_peek_error() }, 0);
        assert!(PublicKey::from_spki_pem(
            "-----BEGIN PUBLIC KEY-----\n!\n-----END PUBLIC KEY-----\n"
        )
        .is_err());
        assert_eq!(unsafe { ERR_peek_error() }, 0);
    }

    #[test]
    fn cleanup_does_not_remove_a_callers_marked_error() {
        unsafe { ERR_put_error(1, 0, 1, b"caller\0".as_ptr().cast(), 1) };
        let caller_error = unsafe { ERR_peek_error() };
        assert_ne!(caller_error, 0);
        assert_eq!(unsafe { ERR_set_mark() }, 1);

        let result = PublicKey::from_spki_der(&[]);
        let mark_found = unsafe { ERR_pop_to_mark() };
        let remaining_error = unsafe { ERR_peek_error() };
        unsafe { ERR_clear_error() };

        assert!(result.is_err());
        assert_eq!(mark_found, 1);
        assert_eq!(remaining_error, caller_error);
    }
}
