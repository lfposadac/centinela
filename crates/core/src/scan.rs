//! Revisión de cabeceras de un origen verificado.
//!
//! Es la única entrada que hace peticiones a un objetivo: exige una
//! verificación de propiedad vigente del origen exacto y solo sigue
//! redirecciones dentro de ese origen.

use std::time::SystemTime;

use thiserror::Error;

use crate::findings::Finding;
use crate::headers::{self, Headers};
use crate::http::{Http, HttpError, path_in};
use crate::ownership::Verification;
use crate::target::Pinned;

/// Redirecciones que se siguen dentro del mismo origen.
pub const MAX_REDIRECTS: usize = 3;
/// De la página principal solo interesan las cabeceras.
const BODY_BYTES: usize = 16 * 1024;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("no hay una verificación de propiedad para este origen")]
    NotVerified,
    #[error("la verificación de propiedad venció; hay que repetirla")]
    VerificationExpired,
    #[error("el sitio redirige fuera del origen verificado ({0}); no se sigue")]
    LeavesOrigin(String),
    #[error("demasiadas redirecciones")]
    TooManyRedirects,
    #[error(transparent)]
    Http(#[from] HttpError),
}

#[derive(Debug)]
pub struct HeaderScan {
    /// Ruta final que se revisó, tras las redirecciones.
    pub path: String,
    pub status: u16,
    pub findings: Vec<Finding>,
}

pub fn scan_headers(
    verification: &Verification,
    target: &Pinned,
    http: &impl Http,
    now: SystemTime,
) -> Result<HeaderScan, ScanError> {
    authorize(verification, target, now)?;
    let origin = target.origin();
    let mut path = "/".to_owned();
    for _ in 0..=MAX_REDIRECTS {
        let res = http.get(target, &path, BODY_BYTES)?;
        if (300..400).contains(&res.status)
            && let Some(location) = res.header("location")
        {
            let next = origin_url(target, &path)
                .and_then(|base| base.join(location).ok())
                .ok_or_else(|| ScanError::LeavesOrigin(location.to_owned()))?;
            path = path_in(origin, next.as_str())
                .ok_or_else(|| ScanError::LeavesOrigin(next.origin().ascii_serialization()))?;
            continue;
        }
        let pairs: Vec<(&str, &str)> = res.headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let findings = headers::check(&Headers(pairs));
        return Ok(HeaderScan {
            path,
            status: res.status,
            findings,
        });
    }
    Err(ScanError::TooManyRedirects)
}

/// Busca archivos publicados por error. Exige lo mismo que `scan_headers`: una
/// verificación vigente del origen exacto.
pub fn scan_exposed(
    verification: &Verification,
    target: &Pinned,
    http: &impl Http,
    now: SystemTime,
) -> Result<Vec<Finding>, ScanError> {
    authorize(verification, target, now)?;
    Ok(crate::exposed::check(target, http)?)
}

/// Revisa el TLS del origen: certificado, vencimiento y versión.
pub fn scan_tls(
    verification: &Verification,
    target: &Pinned,
    client: &crate::http::Client,
    now: SystemTime,
) -> Result<Vec<Finding>, ScanError> {
    authorize(verification, target, now)?;
    match client.handshake(target) {
        Ok(info) => Ok(crate::tls::check(&info, now)),
        Err(e) => crate::tls::from_error(&e).map(|f| vec![f]).ok_or(ScanError::Http(e)),
    }
}

fn authorize(verification: &Verification, target: &Pinned, now: SystemTime) -> Result<(), ScanError> {
    if &verification.origin != target.origin() {
        return Err(ScanError::NotVerified);
    }
    if !verification.is_valid(now) {
        return Err(ScanError::VerificationExpired);
    }
    Ok(())
}

fn origin_url(target: &Pinned, path: &str) -> Option<url::Url> {
    url::Url::parse(&target.origin().url(path)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Response;
    use crate::ownership::Method;
    use crate::target::Origin;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::time::Duration;

    type Route<'a> = (&'a str, u16, &'a [(&'a str, &'a str)]);
    type Reply = (u16, Vec<(String, String)>);

    /// Servidor falso: respuestas por ruta y registro de lo que se pidió.
    struct Fake {
        routes: HashMap<String, Reply>,
        asked: RefCell<Vec<String>>,
    }

    impl Fake {
        fn new(routes: &[Route<'_>]) -> Self {
            let own = |h: &[(&str, &str)]| h.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            Self {
                routes: routes.iter().map(|(p, s, h)| (p.to_string(), (*s, own(h)))).collect(),
                asked: RefCell::new(Vec::new()),
            }
        }
    }

    impl Http for Fake {
        fn get(&self, _: &Pinned, path: &str, _: usize) -> Result<Response, HttpError> {
            self.asked.borrow_mut().push(path.to_owned());
            let (status, headers) = self.routes.get(path).cloned().unwrap_or((404, Vec::new()));
            Ok(Response {
                status,
                headers,
                body: Vec::new(),
                truncated: false,
            })
        }
    }

    fn origin() -> Origin {
        Origin::parse("sitio.example.com").unwrap()
    }

    fn pinned() -> Pinned {
        Pinned::unchecked(origin(), "93.184.216.34".parse().unwrap())
    }

    fn verified(o: Origin, at: SystemTime) -> Verification {
        Verification {
            origin: o,
            method: Method::Dns,
            verified_at: at,
        }
    }

    #[test]
    fn scans_a_verified_origin_following_redirects_inside_it() {
        let fake = Fake::new(&[
            ("/", 301, &[("Location", "/es/")]),
            ("/es/", 200, &[("Strict-Transport-Security", "max-age=63072000")]),
        ]);
        let now = SystemTime::now();
        let scan = scan_headers(&verified(origin(), now), &pinned(), &fake, now).unwrap();
        assert_eq!(scan.path, "/es/");
        assert_eq!(scan.status, 200);
        assert!(scan.findings.iter().all(|f| !f.id.starts_with("headers.hsts")));
        assert!(scan.findings.iter().any(|f| f.id == "headers.csp.missing"));
        assert_eq!(*fake.asked.borrow(), ["/", "/es/"]);
    }

    #[test]
    fn refuses_without_a_current_verification_of_the_exact_origin() {
        let fake = Fake::new(&[("/", 200, &[])]);
        let now = SystemTime::now();
        // Verificar el dominio padre no autoriza el subdominio, ni otro puerto.
        for other in ["example.com", "sitio.example.com:8443", "otro.example.com"] {
            let v = verified(Origin::parse(other).unwrap(), now);
            assert!(matches!(
                scan_headers(&v, &pinned(), &fake, now),
                Err(ScanError::NotVerified)
            ));
        }
        let old = verified(origin(), now - Duration::from_secs(400 * 24 * 3600));
        assert!(matches!(
            scan_headers(&old, &pinned(), &fake, now),
            Err(ScanError::VerificationExpired)
        ));
        assert!(fake.asked.borrow().is_empty(), "no debe salir ninguna petición");
        let other = verified(Origin::parse("otro.example.com").unwrap(), now);
        assert!(matches!(
            scan_exposed(&other, &pinned(), &fake, now),
            Err(ScanError::NotVerified)
        ));
        assert!(fake.asked.borrow().is_empty());
    }

    #[test]
    fn never_follows_a_redirect_out_of_the_origin() {
        let now = SystemTime::now();
        for location in [
            "https://otro.example.com/",
            "http://sitio.example.com/",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1/",
            "//10.0.0.1/admin",
        ] {
            let fake = Fake::new(&[("/", 302, &[("Location", location)])]);
            let r = scan_headers(&verified(origin(), now), &pinned(), &fake, now);
            assert!(matches!(r, Err(ScanError::LeavesOrigin(_))), "{location}");
            assert_eq!(*fake.asked.borrow(), ["/"], "{location}");
        }
    }

    #[test]
    fn stops_redirect_loops() {
        let fake = Fake::new(&[("/", 302, &[("Location", "/")])]);
        let now = SystemTime::now();
        assert!(matches!(
            scan_headers(&verified(origin(), now), &pinned(), &fake, now),
            Err(ScanError::TooManyRedirects)
        ));
        assert_eq!(fake.asked.borrow().len(), MAX_REDIRECTS + 1);
    }
}
