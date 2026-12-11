//! TLS：自签证书生成/持久化、指纹计算与校验。
//!
//! 采用 TOFU（Trust On First Use）：首次连接记录对端证书指纹，
//! 之后每次连接比对，不一致即中止（防同网段中间人）。

use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// 自签证书的 SAN，仅作标识用，指纹才是唯一凭据。
pub const CERT_SAN: &str = "lingxi.local";

/// 持久化的证书身份。
pub struct Identity {
    pub cert_pem: String,
    pub key_pem: String,
    pub fingerprint: [u8; 32],
}

pub fn fingerprint_of(der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(der);
    h.finalize().into()
}

pub fn to_hex(fp: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in fp {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn from_hex(s: &str) -> Result<[u8; 32]> {
    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_lowercase();
    if clean.len() != 64 {
        return Err(CoreError::InvalidArgument(
            "fingerprint must be 64 hex characters".into(),
        ));
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte = &clean[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(byte, 16)
            .map_err(|e| CoreError::InvalidArgument(format!("bad hex: {e}")))?;
    }
    Ok(out)
}

fn fingerprint_of_pem(pem: &str) -> Result<[u8; 32]> {
    let certs = parse_certs(pem)?;
    let first = certs
        .first()
        .ok_or_else(|| CoreError::InvalidArgument("empty certificate".into()))?;
    Ok(fingerprint_of(first.as_ref()))
}

fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut reader = BufReader::new(pem.as_bytes());
    let certs: std::result::Result<Vec<_>, _> = rustls_pemfile::certs(&mut reader).collect();
    certs.map_err(CoreError::Io)
}

fn parse_key(pem: &str) -> Result<PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(CoreError::Io)?
        .ok_or_else(|| CoreError::InvalidArgument("no private key found".into()))
}

/// 从目录加载证书，不存在则生成并落盘。
pub fn load_or_create(dir: &Path) -> Result<Identity> {
    fs::create_dir_all(dir)?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");

    if cert_path.exists() && key_path.exists() {
        if let (Ok(cert_pem), Ok(key_pem)) = (
            fs::read_to_string(&cert_path),
            fs::read_to_string(&key_path),
        ) {
            match fingerprint_of_pem(&cert_pem) {
                Ok(fingerprint) => {
                    return Ok(Identity {
                        cert_pem,
                        key_pem,
                        fingerprint,
                    })
                }
                Err(e) => tracing::warn!("existing cert unreadable ({e}), regenerating"),
            }
        }
    }

    let key_pair = rcgen::KeyPair::generate()
        .map_err(|e| CoreError::InvalidArgument(format!("keygen: {e}")))?;
    let mut params = rcgen::CertificateParams::new(vec![CERT_SAN.to_string()])
        .map_err(|e| CoreError::InvalidArgument(format!("cert params: {e}")))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, CERT_SAN);

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CoreError::InvalidArgument(format!("self sign: {e}")))?;

    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    let fingerprint = fingerprint_of(cert.der().as_ref());

    fs::write(&cert_path, &cert_pem)?;
    fs::write(&key_path, &key_pem)?;

    Ok(Identity {
        cert_pem,
        key_pem,
        fingerprint,
    })
}

/// 统一获取 crypto provider。
///
/// rustls 0.23 起 `ring::default_provider` 被标记弃用（提示不支持后量子算法），
/// 但 ring 仍是交叉编译最省事的选择（aws-lc-rs 需要 CMake/Go 工具链）。
/// 这里集中豁免该 lint，等 rustls 提供更合适的构造方式再替换。
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 构造服务端 TLS 配置。
pub fn server_config(identity: &Identity) -> Result<Arc<rustls::ServerConfig>> {
    let certs = parse_certs(&identity.cert_pem)?;
    let key = parse_key(&identity.key_pem)?;

    let config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::InvalidArgument(format!("tls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| CoreError::InvalidArgument(format!("server cert: {e}")))?;

    Ok(Arc::new(config))
}

/// 构造客户端 TLS 配置。`expected` 为 None 时接受任意证书（TOFU 首次）。
pub fn client_config(expected: Option<[u8; 32]>) -> Result<rustls::ClientConfig> {
    let provider = crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| CoreError::InvalidArgument(format!("tls versions: {e}")))?;

    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = match expected {
        Some(fp) => Arc::new(FingerprintVerifier {
            expected: fp,
            provider,
        }),
        None => Arc::new(AcceptAnyVerifier { provider }),
    };

    Ok(builder
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if fingerprint_of(end_entity.as_ref()) == self.expected {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "certificate fingerprint mismatch".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct AcceptAnyVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for AcceptAnyVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip() {
        let der = b"fake certificate bytes";
        let fp = fingerprint_of(der);
        let hex = to_hex(&fp);
        assert_eq!(hex.len(), 64);
        assert_eq!(from_hex(&hex).expect("parse"), fp);
    }

    #[test]
    fn rejects_bad_hex() {
        assert!(from_hex("abc").is_err());
        assert!(
            from_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_err()
        );
    }

    #[test]
    fn identity_persists() {
        let dir = tempfile::tempdir().expect("tmp");
        let a = load_or_create(dir.path()).expect("create");
        let b = load_or_create(dir.path()).expect("load");
        assert_eq!(a.fingerprint, b.fingerprint);
    }
}
