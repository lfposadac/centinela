//! Cabeceras de seguridad de una respuesta HTTP.
//!
//! Revisión pasiva: mira la respuesta de la página principal, no envía nada
//! adicional. Referencias: OWASP Secure Headers Project y MDN.

use crate::findings::{Finding, Observed, Severity};

/// Seis meses: el mínimo razonable de `max-age` para HSTS.
pub const HSTS_MIN_SECONDS: u64 = 15_552_000;

/// Cabeceras de una respuesta, con nombres sin distinguir mayúsculas.
pub struct Headers<'a>(pub Vec<(&'a str, &'a str)>);

impl<'a> Headers<'a> {
    fn get(&self, name: &str) -> Option<&'a str> {
        self.0
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    fn all(&self, name: &str) -> impl Iterator<Item = &'a str> + '_ {
        let name = name.to_owned();
        self.0
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(&name))
            .map(|(_, v)| *v)
    }
}

fn finding(
    id: &'static str,
    severity: Severity,
    title: &str,
    evidence: impl Into<String>,
    fix: &'static str,
) -> Finding {
    Finding {
        id,
        severity,
        title: title.to_owned(),
        evidence: evidence.into(),
        observed: Vec::new(),
        fix,
    }
}

/// Adjunta la cabecera exacta que respalda el hallazgo.
fn seen(mut f: Finding, name: &str, value: &str) -> Finding {
    f.observed.push(Observed::new(name, value));
    f
}

/// Directiva de una política tipo CSP (`directiva valor valor; …`).
fn directive<'a>(policy: &'a str, name: &str) -> Option<&'a str> {
    policy.split(';').map(str::trim).find_map(|d| {
        let (k, v) = d.split_once(char::is_whitespace).unwrap_or((d, ""));
        k.eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

pub fn check(h: &Headers<'_>) -> Vec<Finding> {
    let mut out = Vec::new();

    match h.get("strict-transport-security") {
        None => out.push(finding(
            "headers.hsts.missing",
            Severity::Medium,
            "Falta Strict-Transport-Security",
            "la respuesta no trae HSTS",
            "Agrega `Strict-Transport-Security: max-age=31536000; includeSubDomains` para que el navegador nunca use http.",
        )),
        Some(v) => {
            let max_age = v
                .split(';')
                .find_map(|p| {
                    let (k, val) = p.trim().split_once('=')?;
                    k.trim().eq_ignore_ascii_case("max-age").then(|| val.trim().trim_matches('"'))
                })
                .and_then(|s| s.parse::<u64>().ok());
            match max_age {
                Some(s) if s >= HSTS_MIN_SECONDS => {}
                _ => out.push(seen(
                    finding(
                        "headers.hsts.short",
                        Severity::Low,
                        "HSTS con vigencia corta o inválida",
                        match max_age {
                            Some(s) => format!("max-age de {s} segundos, menos de seis meses"),
                            None => "sin un max-age válido".to_owned(),
                        },
                        "Usa un max-age de al menos 15552000 segundos (seis meses); lo usual es un año.",
                    ),
                    "Strict-Transport-Security",
                    v,
                )),
            }
        }
    }

    let csp = h.get("content-security-policy");
    match csp {
        None => out.push(finding(
            "headers.csp.missing",
            Severity::Medium,
            "Falta Content-Security-Policy",
            "la respuesta no trae CSP",
            "Define una CSP que limite de dónde se cargan scripts; empieza con `default-src 'self'` y ajusta.",
        )),
        Some(policy) => {
            let scripts = directive(policy, "script-src").or_else(|| directive(policy, "default-src"));
            if let Some(src) = scripts {
                let tokens: Vec<String> = src.split_whitespace().map(str::to_ascii_lowercase).collect();
                let nonce_or_hash = tokens.iter().any(|t| t.starts_with("'nonce-") || t.starts_with("'sha"));
                if tokens.iter().any(|t| t == "'unsafe-inline'") && !nonce_or_hash {
                    out.push(seen(
                        finding(
                            "headers.csp.unsafe_inline",
                            Severity::Medium,
                            "La CSP permite scripts en línea",
                            format!("script-src {src}"),
                            "Quita 'unsafe-inline' de script-src y usa nonces o hashes para los scripts en línea.",
                        ),
                        "Content-Security-Policy",
                        policy,
                    ));
                }
                if tokens.iter().any(|t| t == "*" || t == "https:" || t == "http:") {
                    out.push(seen(
                        finding(
                            "headers.csp.wildcard",
                            Severity::Low,
                            "La CSP permite scripts de cualquier origen",
                            format!("script-src {src}"),
                            "Enumera los orígenes de los que cargas scripts en vez de usar comodines.",
                        ),
                        "Content-Security-Policy",
                        policy,
                    ));
                }
            }
        }
    }

    let frames = csp.and_then(|p| directive(p, "frame-ancestors")).is_some() || h.get("x-frame-options").is_some();
    if !frames {
        out.push(finding(
            "headers.framing.missing",
            Severity::Low,
            "La página se puede incrustar en otros sitios",
            "sin frame-ancestors en la CSP ni X-Frame-Options",
            "Agrega `frame-ancestors 'none'` (o los orígenes permitidos) a la CSP para evitar clickjacking.",
        ));
    }

    let nosniff = h.get("x-content-type-options");
    if !nosniff.is_some_and(|v| v.trim().eq_ignore_ascii_case("nosniff")) {
        let f = finding(
            "headers.nosniff.missing",
            Severity::Low,
            "Falta X-Content-Type-Options: nosniff",
            "el navegador puede adivinar el tipo de contenido",
            "Agrega `X-Content-Type-Options: nosniff`.",
        );
        out.push(match nosniff {
            Some(v) => seen(f, "X-Content-Type-Options", v),
            None => f,
        });
    }

    if h.get("referrer-policy").is_none() {
        out.push(finding(
            "headers.referrer.missing",
            Severity::Info,
            "Falta Referrer-Policy",
            "se usa la política por defecto del navegador",
            "Agrega `Referrer-Policy: strict-origin-when-cross-origin` o una más estricta.",
        ));
    }

    for name in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"] {
        if let Some(v) = h.get(name).filter(|v| v.chars().any(|c| c.is_ascii_digit())) {
            out.push(seen(
                finding(
                    "headers.version_disclosure",
                    Severity::Low,
                    "La respuesta revela la versión del software",
                    format!("la cabecera {name} anuncia una versión"),
                    "Oculta la versión en la configuración del servidor; además, ayuda a priorizar actualizaciones.",
                ),
                name,
                v,
            ));
        }
    }

    for cookie in h.all("set-cookie") {
        let (pair, attrs) = cookie.split_once(';').unwrap_or((cookie, ""));
        let name = pair.split('=').next().unwrap_or("").trim();
        let attrs: Vec<String> = attrs.split(';').map(|a| a.trim().to_ascii_lowercase()).collect();
        let has = |a: &str| attrs.iter().any(|x| x == a || x.starts_with(&format!("{a}=")));
        let missing: Vec<&str> = [("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")]
            .into_iter()
            .filter(|(_, k)| !has(k))
            .map(|(label, _)| label)
            .collect();
        if !missing.is_empty() {
            // Solo el nombre de la cookie: su valor puede ser una sesión.
            out.push(seen(
                finding(
                    "headers.cookie.flags",
                    Severity::Medium,
                    "Cookie sin atributos de seguridad",
                    format!("cookie `{name}` sin {}", missing.join(", ")),
                    "Marca las cookies de sesión con Secure, HttpOnly y SameSite=Lax (o Strict).",
                ),
                "Set-Cookie",
                cookie,
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(h: Vec<(&str, &str)>) -> Vec<&'static str> {
        check(&Headers(h)).into_iter().map(|f| f.id).collect()
    }

    const GOOD: [(&str, &str); 6] = [
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        (
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
        ),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Server", "nginx"),
        ("Set-Cookie", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
    ];

    #[test]
    fn a_well_configured_site_has_no_findings() {
        assert_eq!(ids(GOOD.to_vec()), Vec::<&str>::new());
    }

    #[test]
    fn an_empty_response_reports_every_missing_header() {
        assert_eq!(
            ids(vec![]),
            vec![
                "headers.hsts.missing",
                "headers.csp.missing",
                "headers.framing.missing",
                "headers.nosniff.missing",
                "headers.referrer.missing"
            ]
        );
    }

    #[test]
    fn weak_values() {
        let mut h = GOOD.to_vec();
        h[0] = ("strict-transport-security", "Max-Age=300");
        h[1] = ("content-security-policy", "script-src 'self' 'unsafe-inline' https:");
        h[2] = ("x-content-type-options", "sniff");
        assert_eq!(
            ids(h),
            vec![
                "headers.hsts.short",
                "headers.csp.unsafe_inline",
                "headers.csp.wildcard",
                "headers.framing.missing",
                "headers.nosniff.missing"
            ]
        );
        // 'unsafe-inline' junto a un nonce lo ignoran los navegadores modernos.
        let mut h = GOOD.to_vec();
        h[1] = (
            "Content-Security-Policy",
            "script-src 'unsafe-inline' 'nonce-x'; frame-ancestors 'self'",
        );
        assert!(ids(h).is_empty());
        // X-Frame-Options también protege del clickjacking.
        let mut h = GOOD.to_vec();
        h[1] = ("Content-Security-Policy", "default-src 'self'");
        h.push(("X-Frame-Options", "DENY"));
        assert!(ids(h).is_empty());
    }

    #[test]
    fn version_disclosure_and_cookies_never_leak_values() {
        let mut h = GOOD.to_vec();
        h[4] = ("Server", "Apache/2.4.49 (Unix)");
        h[5] = ("Set-Cookie", "session=s3cr3t-value; Path=/");
        h.push(("X-Powered-By", "PHP/8.1.2"));
        let found = check(&Headers(h));
        let ids: Vec<_> = found.iter().map(|f| f.id).collect();
        assert_eq!(
            ids,
            vec![
                "headers.version_disclosure",
                "headers.version_disclosure",
                "headers.cookie.flags"
            ]
        );
        assert_eq!(found[0].evidence, "la cabecera Server anuncia una versión");
        assert_eq!(found[0].observed[0].value, "Apache/2.4.49 (Unix)");
        let cookie = &found[2];
        assert_eq!(cookie.evidence, "cookie `session` sin Secure, HttpOnly, SameSite");
        assert!(found.iter().all(|f| !f.evidence.contains("s3cr3t")));
        assert!(
            found
                .iter()
                .flat_map(|f| &f.observed)
                .all(|o| !o.value.contains("s3cr3t"))
        );
        assert_eq!(cookie.observed, vec![Observed::new("Set-Cookie", "session=x; Path=/")]);
        assert_eq!(cookie.observed[0].value, "session=[oculto]; Path=/");
    }

    #[test]
    fn findings_carry_the_exact_header_that_supports_them() {
        let mut h = GOOD.to_vec();
        h[0] = ("Strict-Transport-Security", "max-age=3600");
        h[4] = ("Server", "nginx/1.18.0");
        let found = check(&Headers(h));
        let hsts = found.iter().find(|f| f.id == "headers.hsts.short").expect("hsts");
        assert_eq!(hsts.evidence, "max-age de 3600 segundos, menos de seis meses");
        assert_eq!(
            hsts.observed,
            vec![Observed::new("Strict-Transport-Security", "max-age=3600")]
        );
        let server = found
            .iter()
            .find(|f| f.id == "headers.version_disclosure")
            .expect("server");
        assert_eq!(server.observed[0].value, "nginx/1.18.0");
        // Una ausencia no tiene cabecera que mostrar.
        let missing = check(&Headers(vec![]));
        assert!(missing.iter().all(|f| f.observed.is_empty()));
    }
}
