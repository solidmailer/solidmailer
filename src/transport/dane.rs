use super::*;
use hickory_resolver::proto::rr::{
    RData,
    rdata::{
        TLSA,
        tlsa::{CertUsage, Matching, Selector},
    },
};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{aws_lc_rs::default_provider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256, Sha512};
use std::sync::Arc;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct Dane(Vec<TLSA>);
fn matches_association(t: &TLSA, der: &[u8]) -> bool {
    let bytes = match t.selector {
        Selector::Full => der,
        Selector::Spki => match x509_parser::parse_x509_certificate(der) {
            Ok((_, cert)) => cert.tbs_certificate.subject_pki.raw,
            Err(_) => return false,
        },
        _ => return false,
    };
    match t.matching {
        Matching::Raw => t.cert_data == bytes,
        Matching::Sha256 => Sha256::digest(bytes)[..] == t.cert_data,
        Matching::Sha512 => Sha512::digest(bytes)[..] == t.cert_data,
        _ => false,
    }
}
impl ServerCertVerifier for Dane {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        let mut roots = RootCertStore::empty();
        for t in &self.0 {
            match t.cert_usage {
                CertUsage::DaneEe if matches_association(t, end) => {
                    return Ok(ServerCertVerified::assertion());
                }
                CertUsage::DaneTa => {
                    if t.selector == Selector::Full && t.matching == Matching::Raw {
                        let _ = roots.add(CertificateDer::from(t.cert_data.as_slice()));
                    }
                    for anchor in chain {
                        if matches_association(t, anchor) {
                            let _ = roots.add(anchor.clone());
                        }
                    }
                }
                _ => (),
            }
        }
        let verifier = WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|_| Error::General("TLSA certificate mismatch".into()))?;
        verifier.verify_server_cert(end, chain, name, ocsp, now)
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            sig,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            sig,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
pub(crate) struct Route {
    pub connector: Option<TlsConnector>,
    pub strict: bool,
    pub matches: bool,
    pub kind: &'static str,
    pub lines: Vec<String>,
}
impl Route {
    pub async fn check(
        resolver: &TokioResolver,
        mx: &str,
        signed: bool,
        sts: &Policy,
        strict: bool,
    ) -> Result<Self> {
        if signed {
            let name = format!("_25._tcp.{mx}.");
            let entries = match resolver.lookup(name.as_str(), RecordType::TLSA).await {
                Ok(records) => {
                    let mut tlsas = Vec::new();
                    for record in records.answers() {
                        ensure!(
                            !record.proof.is_bogus() && !record.proof.is_indeterminate(),
                            "TLSA DNSSEC validation failed"
                        );
                        if let RData::TLSA(t) = &record.data
                            && record.proof.is_secure()
                        {
                            tlsas.push(t.clone());
                        }
                    }
                    tlsas
                }
                Err(e) if e.is_no_records_found() || e.is_nx_domain() => vec![],
                Err(e) => return Err(e.into()),
            };
            if !entries.is_empty() {
                let lines = entries.iter().map(|t| t.to_string()).collect();
                let config = ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(Dane(entries)))
                    .with_no_client_auth();
                return Ok(Self {
                    connector: Some(TlsConnector::from(Arc::new(config))),
                    strict: true,
                    matches: true,
                    kind: "tlsa",
                    lines,
                });
            }
        }
        Ok(Self {
            connector: None,
            strict: strict || sts.mode == "enforce",
            matches: sts.accepts(mx),
            kind: if sts.applies() {
                "sts"
            } else {
                "no-policy-found"
            },
            lines: sts.lines.clone(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifies_dane_end_entity_associations() {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["mx.example.test".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let mut association = TLSA::new(
            CertUsage::DaneEe,
            Selector::Spki,
            Matching::Sha256,
            Sha256::digest(rcgen::PublicKeyData::subject_public_key_info(&key)).to_vec(),
        );
        assert!(matches_association(&association, cert.der()));
        association.cert_data[0] ^= 1;
        assert!(!matches_association(&association, cert.der()));
        let full = TLSA::new(
            CertUsage::DaneEe,
            Selector::Full,
            Matching::Sha512,
            Sha512::digest(cert.der()).to_vec(),
        );
        assert!(matches_association(&full, cert.der()));
    }
}
