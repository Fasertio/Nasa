//! `CheckForKeys`: detect whether matched content is (or embeds) an X.509
//! certificate that also carries its own private key material.

/// Returns `true` if `content` contains at least one PEM block that
/// parses as a valid X.509 certificate *and* at least one PEM block
/// whose label identifies it as a private key.
///
/// A certificate with no accompanying private key is just public key
/// material and is intentionally not flagged: the point of `CheckForKeys`
/// is finding identity material an attacker could use, not every
/// certificate on disk.
pub(crate) fn embeds_private_key(content: &[u8]) -> bool {
    let mut has_certificate = false;
    let mut has_private_key = false;

    for pem in x509_parser::pem::Pem::iter_from_buffer(content).flatten() {
        if pem.label == "CERTIFICATE" {
            if x509_parser::parse_x509_certificate(&pem.contents).is_ok() {
                has_certificate = true;
            }
        } else if pem.label.ends_with("PRIVATE KEY") {
            has_private_key = true;
        }
    }

    has_certificate && has_private_key
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;

    #[test]
    fn cert_with_private_key_is_flagged() {
        let cert = generate_simple_self_signed(vec!["nasa.test".to_string()])
            .expect("throwaway test cert generation");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let combined = format!("{cert_pem}\n{key_pem}");

        assert!(embeds_private_key(combined.as_bytes()));
    }

    #[test]
    fn cert_without_private_key_is_not_flagged() {
        let cert = generate_simple_self_signed(vec!["nasa.test".to_string()])
            .expect("throwaway test cert generation");
        let cert_pem = cert.cert.pem();

        assert!(!embeds_private_key(cert_pem.as_bytes()));
    }

    #[test]
    fn garbage_content_is_not_flagged() {
        assert!(!embeds_private_key(b"not a certificate at all"));
    }

    #[test]
    fn private_key_alone_without_a_valid_cert_is_not_flagged() {
        let cert = generate_simple_self_signed(vec!["nasa.test".to_string()])
            .expect("throwaway test cert generation");
        let key_pem = cert.key_pair.serialize_pem();

        assert!(!embeds_private_key(key_pem.as_bytes()));
    }
}
