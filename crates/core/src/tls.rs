//! TLS del sitio: si el certificado sirve, cuándo vence y qué versión se negocia.
//!
//! Un solo saludo TLS, sin petición HTTP. rustls ya rechaza lo inseguro (TLS
//! 1.0 y 1.1, cifrados débiles, certificados inválidos); aquí se traduce cada
//! rechazo en un hallazgo con su arreglo, y se avisa antes de que el
//! certificado venza.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use x509_parser::prelude::{FromDer, X509Certificate};

use crate::findings::{Finding, Severity};
use crate::http::{CertProblem, HttpError, TlsInfo};

const DAY: u64 = 86_400;

fn finding(id: &'static str, severity: Severity, title: &str, evidence: String, fix: &'static str) -> Finding {
    Finding {
        id,
        severity,
        title: title.to_owned(),
        evidence,
        observed: Vec::new(),
        fix,
    }
}

/// Hallazgos de un saludo TLS que salió bien.
pub fn check(info: &TlsInfo, now: SystemTime) -> Vec<Finding> {
    let mut out = Vec::new();
    if info.version != "TLS 1.3" {
        out.push(finding(
            "tls.no_tls13",
            Severity::Info,
            "El servidor no negocia TLS 1.3",
            format!("se negoció {} ({})", info.version, info.cipher),
            "Activa TLS 1.3 en el servidor o en el balanceador; es más rápido y quita cifrados viejos.",
        ));
    }
    let Ok((_, cert)) = X509Certificate::from_der(&info.leaf) else {
        return out;
    };
    let not_after = UNIX_EPOCH + Duration::from_secs(u64::try_from(cert.validity().not_after.timestamp()).unwrap_or(0));
    let left = not_after.duration_since(now).map(|d| d.as_secs() / DAY).unwrap_or(0);
    let (severity, fix) = match left {
        0..=6 => (
            Severity::High,
            "Renueva el certificado ya; si usas Let's Encrypt, revisa por qué falló la renovación automática.",
        ),
        7..=20 => (
            Severity::Medium,
            "Renueva el certificado en estos días y automatiza la renovación.",
        ),
        _ => return out,
    };
    out.push(finding(
        "tls.expiring",
        severity,
        "El certificado está por vencer",
        format!("vence en {left} días"),
        fix,
    ));
    out
}

/// El hallazgo que corresponde a un saludo rechazado, o `None` si el error no
/// es del certificado ni de TLS (por ejemplo, el servidor no responde).
pub fn from_error(e: &HttpError) -> Option<Finding> {
    let fix_cert = "Instala un certificado vigente para este dominio exacto, firmado por una autoridad reconocida (Let's Encrypt sirve), con la cadena completa.";
    match e {
        HttpError::Certificate(p) => Some(finding(
            match p {
                CertProblem::Expired => "tls.cert_expired",
                CertProblem::NotYetValid => "tls.cert_not_yet_valid",
                CertProblem::WrongName => "tls.cert_wrong_name",
                CertProblem::UnknownIssuer => "tls.cert_untrusted",
                CertProblem::Other(_) => "tls.cert_invalid",
            },
            Severity::Critical,
            "El certificado no es válido",
            format!("el certificado {p}"),
            fix_cert,
        )),
        HttpError::Tls(msg) => Some(finding(
            "tls.handshake_failed",
            Severity::High,
            "No se pudo establecer una conexión TLS segura",
            msg.clone(),
            "Revisa que el servidor acepte TLS 1.2 o 1.3 con cifrados actuales; las versiones viejas ya no son seguras.",
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(days_left: i64) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec!["sitio.example.com".to_owned()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(60);
        params.not_after = now + time::Duration::days(days_left);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn info(version: &'static str, leaf: Vec<u8>) -> TlsInfo {
        TlsInfo {
            version,
            cipher: "TLS13_AES_128_GCM_SHA256".into(),
            leaf,
        }
    }

    #[test]
    fn warns_before_the_certificate_expires() {
        let now = SystemTime::now();
        assert!(check(&info("TLS 1.3", cert(90)), now).is_empty());
        let soon = check(&info("TLS 1.3", cert(12)), now);
        assert_eq!(soon[0].id, "tls.expiring");
        assert_eq!(soon[0].severity, Severity::Medium);
        let urgent = check(&info("TLS 1.3", cert(3)), now);
        assert_eq!(urgent[0].severity, Severity::High);
        assert!(urgent[0].evidence.starts_with("vence en"));
    }

    #[test]
    fn notes_when_tls13_is_missing() {
        let found = check(&info("TLS 1.2", cert(90)), SystemTime::now());
        assert_eq!(found[0].id, "tls.no_tls13");
    }

    #[test]
    fn invalid_certificates_are_critical() {
        let f = from_error(&HttpError::Certificate(CertProblem::WrongName)).unwrap();
        assert_eq!((f.id, f.severity), ("tls.cert_wrong_name", Severity::Critical));
        assert_eq!(f.evidence, "el certificado es de otro dominio");
        assert!(from_error(&HttpError::Timeout).is_none());
    }
}
