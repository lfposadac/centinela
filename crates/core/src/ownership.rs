//! Verificación de propiedad de un objetivo (docs/ownership.md).
//!
//! El dueño publica un reto aleatorio en un registro TXT de su DNS o en un
//! archivo bajo `/.well-known` de su sitio. Es el mismo esquema de ACME
//! (RFC 8555): solo quien controla el dominio o el servidor puede hacerlo.

use std::fmt;
use std::time::{Duration, SystemTime};

use rand::RngCore;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::target::Origin;

/// Prefijo del reto; hace reconocible el registro o el archivo.
pub const PREFIX: &str = "centinela-verify=";
/// Ruta del archivo de verificación.
pub const WELL_KNOWN_PATH: &str = "/.well-known/centinela-verify.txt";
/// Tamaño máximo del archivo: un reto tiene menos de 100 bytes.
pub const MAX_FILE_BYTES: usize = 1024;
/// Cuánto vale una verificación; se repite antes de cada revisión programada.
pub const VALIDITY: Duration = Duration::from_secs(30 * 24 * 60 * 60);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("no se encontró el reto en el registro TXT {0}")]
    DnsNotFound(String),
    #[error("no se pudo consultar el DNS")]
    DnsUnavailable,
    #[error("el archivo de verificación respondió {0}; debe responder 200 sin redirecciones")]
    FileStatus(u16),
    #[error("el archivo de verificación supera {MAX_FILE_BYTES} bytes")]
    FileTooLarge,
    #[error("el archivo de verificación no contiene el reto")]
    FileMismatch,
    #[error("no se pudo descargar el archivo de verificación")]
    FileUnavailable,
}

/// Reto de 32 bytes aleatorios en hexadecimal.
#[derive(Clone, PartialEq, Eq)]
pub struct Challenge(String);

impl Challenge {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Reconstruye un reto guardado; `None` si no tiene el formato.
    pub fn from_stored(token: &str) -> Option<Self> {
        (token.len() == 64 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| Self(token.to_owned()))
    }

    pub fn token(&self) -> &str {
        &self.0
    }

    /// Lo que el dueño publica: `centinela-verify=<token>`.
    pub fn value(&self) -> String {
        format!("{PREFIX}{}", self.0)
    }

    /// Compara en tiempo constante con lo publicado (sin espacios alrededor).
    fn matches(&self, published: &str) -> bool {
        let want = self.value();
        let got = published.trim();
        got.len() == want.len() && bool::from(got.as_bytes().ct_eq(want.as_bytes()))
    }
}

// El reto es un secreto hasta que se publica: no aparece en los registros.
impl fmt::Debug for Challenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Challenge(…)")
    }
}

/// Nombre del registro TXT para un origen.
pub fn dns_name(origin: &Origin) -> String {
    format!("_centinela-challenge.{}", origin.host())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Dns,
    WellKnown,
}

/// Consulta registros TXT. Cada elemento es un registro completo (las cadenas
/// de un mismo registro ya unidas).
pub trait TxtLookup {
    fn txt(&self, name: &str) -> Result<Vec<String>, VerifyError>;
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Descarga una URL sin seguir redirecciones y con un límite de bytes. La
/// implementación real conecta a la IP validada por [`crate::target`].
pub trait Fetcher {
    fn get_without_redirects(&self, url: &str, max_bytes: usize) -> Result<Response, VerifyError>;
}

/// Verificación vigente de un origen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub origin: Origin,
    pub method: Method,
    pub verified_at: SystemTime,
}

impl Verification {
    pub fn expires_at(&self) -> SystemTime {
        self.verified_at + VALIDITY
    }

    pub fn is_valid(&self, now: SystemTime) -> bool {
        now < self.expires_at()
    }
}

pub fn verify_dns(
    origin: &Origin,
    challenge: &Challenge,
    dns: &impl TxtLookup,
    now: SystemTime,
) -> Result<Verification, VerifyError> {
    let name = dns_name(origin);
    let records = dns.txt(&name)?;
    if records.iter().any(|r| challenge.matches(r)) {
        Ok(Verification {
            origin: origin.clone(),
            method: Method::Dns,
            verified_at: now,
        })
    } else {
        Err(VerifyError::DnsNotFound(name))
    }
}

pub fn verify_well_known(
    origin: &Origin,
    challenge: &Challenge,
    http: &impl Fetcher,
    now: SystemTime,
) -> Result<Verification, VerifyError> {
    let res = http.get_without_redirects(&origin.url(WELL_KNOWN_PATH), MAX_FILE_BYTES + 1)?;
    if res.status != 200 {
        return Err(VerifyError::FileStatus(res.status));
    }
    if res.body.len() > MAX_FILE_BYTES {
        return Err(VerifyError::FileTooLarge);
    }
    let text = String::from_utf8_lossy(&res.body);
    if challenge.matches(&text) {
        Ok(Verification {
            origin: origin.clone(),
            method: Method::WellKnown,
            verified_at: now,
        })
    } else {
        Err(VerifyError::FileMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct Dns(HashMap<String, Vec<String>>);

    impl TxtLookup for Dns {
        fn txt(&self, name: &str) -> Result<Vec<String>, VerifyError> {
            Ok(self.0.get(name).cloned().unwrap_or_default())
        }
    }

    struct Http {
        status: u16,
        body: Vec<u8>,
        asked: RefCell<Vec<(String, usize)>>,
    }

    impl Fetcher for Http {
        fn get_without_redirects(&self, url: &str, max: usize) -> Result<Response, VerifyError> {
            self.asked.borrow_mut().push((url.to_owned(), max));
            Ok(Response {
                status: self.status,
                body: self.body.clone(),
            })
        }
    }

    fn http(status: u16, body: &str) -> Http {
        Http {
            status,
            body: body.as_bytes().to_vec(),
            asked: RefCell::new(vec![]),
        }
    }

    fn origin(s: &str) -> Origin {
        Origin::parse(s).unwrap()
    }

    #[test]
    fn challenges_are_random_hex_and_never_printed() {
        let a = Challenge::generate();
        let b = Challenge::generate();
        assert_ne!(a.token(), b.token());
        assert_eq!(a.token().len(), 64);
        assert!(Challenge::from_stored(a.token()).is_some());
        assert!(Challenge::from_stored("xyz").is_none());
        assert!(Challenge::from_stored(&"A".repeat(64)).is_none(), "solo minúsculas");
        assert_eq!(format!("{a:?}"), "Challenge(…)");
        assert!(a.value().starts_with("centinela-verify="));
    }

    #[test]
    fn dns_verification_needs_the_exact_value_on_the_exact_host() {
        let o = origin("tienda.example.com");
        let c = Challenge::generate();
        let now = SystemTime::now();
        let dns = Dns(HashMap::from([
            (
                "_centinela-challenge.tienda.example.com".to_owned(),
                vec!["v=spf1 -all".to_owned(), format!(" {} ", c.value())],
            ),
            ("_centinela-challenge.example.com".to_owned(), vec![c.value()]),
        ]));
        assert_eq!(verify_dns(&o, &c, &dns, now).map(|v| v.method), Ok(Method::Dns));

        let other = Challenge::generate();
        assert!(matches!(
            verify_dns(&o, &other, &dns, now),
            Err(VerifyError::DnsNotFound(_))
        ));
        // Verificar el dominio padre no verifica los subdominios.
        let api = origin("api.example.com");
        assert!(verify_dns(&api, &c, &dns, now).is_err());
        // Ni un valor que solo contiene el reto.
        let dns = Dns(HashMap::from([(dns_name(&o), vec![format!("{}extra", c.value())])]));
        assert!(verify_dns(&o, &c, &dns, now).is_err());
    }

    #[test]
    fn file_verification_asks_the_same_origin_without_redirects() {
        let o = origin("https://tienda.example.com:8443/app");
        let c = Challenge::generate();
        let now = SystemTime::now();
        let ok = http(200, &format!("{}\n", c.value()));
        assert_eq!(
            verify_well_known(&o, &c, &ok, now).map(|v| v.method),
            Ok(Method::WellKnown)
        );
        assert_eq!(
            ok.asked.borrow().first().cloned(),
            Some((
                "https://tienda.example.com:8443/.well-known/centinela-verify.txt".to_owned(),
                MAX_FILE_BYTES + 1
            ))
        );

        assert_eq!(
            verify_well_known(&o, &c, &http(301, ""), now),
            Err(VerifyError::FileStatus(301)),
            "una redirección no prueba nada"
        );
        assert_eq!(
            verify_well_known(&o, &c, &http(404, ""), now),
            Err(VerifyError::FileStatus(404))
        );
        assert_eq!(
            verify_well_known(&o, &c, &http(200, "otra cosa"), now),
            Err(VerifyError::FileMismatch)
        );
        let big = format!("{}{}", c.value(), " ".repeat(MAX_FILE_BYTES));
        assert_eq!(
            verify_well_known(&o, &c, &http(200, &big), now),
            Err(VerifyError::FileTooLarge)
        );
    }

    #[test]
    fn verifications_expire_after_thirty_days() {
        let now = SystemTime::now();
        let v = Verification {
            origin: origin("example.com"),
            method: Method::Dns,
            verified_at: now,
        };
        assert!(v.is_valid(now + Duration::from_secs(29 * 24 * 3600)));
        assert!(!v.is_valid(now + VALIDITY));
    }
}
