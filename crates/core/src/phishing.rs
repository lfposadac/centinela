//! Revisión de enlaces y mensajes sospechosos (suplantación, ingeniería social).
//!
//! Nunca abre el enlace ni consulta el dominio: todo sale del texto. Así no
//! choca con la regla 1 de Centinela (solo se conecta a objetivos verificados)
//! y no le avisa al atacante que alguien revisó su enlace. El resultado es un
//! nivel de riesgo con la evidencia de cada señal, nunca un «es seguro».

use url::{Host, Url};

use crate::findings::Severity;

const BRANDS: &str = include_str!("../data/marcas.txt");

/// Acortadores: esconden el destino real.
const SHORTENERS: [&str; 14] = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "acortar.link",
    "rebrand.ly",
    "t.ly",
];

/// Dominios de nivel superior baratos o que se confunden con extensiones de archivo.
const RISKY_TLDS: [&str; 14] = [
    "zip", "mov", "xyz", "top", "click", "link", "icu", "buzz", "rest", "cfd", "sbs", "lol", "monster", "quest",
];

/// Sufijos de dos niveles más comunes en la región. Es una aproximación de la
/// lista pública de sufijos: alcanza para separar el dominio registrable.
const TWO_LEVEL: [&str; 20] = [
    "com.co", "gov.co", "edu.co", "org.co", "net.co", "mil.co", "co.uk", "com.mx", "gob.mx", "com.ar", "gob.ar",
    "com.br", "gov.br", "com.pe", "gob.pe", "com.ec", "gob.ec", "cl.cl", "com.ve", "com.es",
];

const LOGIN_WORDS: [&str; 12] = [
    "login",
    "signin",
    "verify",
    "verificar",
    "actualizar",
    "actualiza",
    "seguridad",
    "security",
    "clave",
    "password",
    "desbloqueo",
    "validar",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brand {
    pub name: String,
    pub domains: Vec<String>,
}

/// Versión de la lista de marcas, para guardarla con cada resultado (regla 5).
pub fn brands_version() -> &'static str {
    BRANDS
        .lines()
        .find_map(|l| l.strip_prefix("# version:"))
        .map(str::trim)
        .unwrap_or("desconocida")
}

pub fn brands() -> Vec<Brand> {
    BRANDS
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let (name, domains) = l.split_once(';')?;
            Some(Brand {
                name: name.trim().to_owned(),
                domains: domains.split(',').map(|d| d.trim().to_ascii_lowercase()).collect(),
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    /// Lo que se vio: la parte del enlace o la frase exacta.
    pub evidence: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkReport {
    /// Tal como apareció en el texto.
    pub input: String,
    pub host: String,
    /// El host con los caracteres de otros alfabetos a la vista (de `xn--…`).
    pub host_unicode: String,
    pub registrable: String,
    pub signals: Vec<Signal>,
    pub risk: Risk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageReport {
    pub links: Vec<LinkReport>,
    pub signals: Vec<Signal>,
    pub risk: Risk,
    pub brands_version: &'static str,
}

fn risk(signals: &[Signal]) -> Risk {
    let high = signals.iter().filter(|s| s.severity >= Severity::High).count();
    let medium = signals.iter().filter(|s| s.severity == Severity::Medium).count();
    if high > 0 || medium >= 2 {
        Risk::High
    } else if medium == 1 || signals.len() >= 2 {
        Risk::Medium
    } else {
        Risk::Low
    }
}

fn signal(id: &'static str, severity: Severity, title: &'static str, evidence: impl Into<String>) -> Signal {
    Signal {
        id,
        severity,
        title,
        evidence: evidence.into(),
    }
}

/// Dominio registrable: las dos últimas etiquetas, o tres con un sufijo de dos niveles.
pub fn registrable(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host.to_owned();
    }
    let last_two = format!("{}.{}", labels[n - 2], labels[n - 1]);
    let take = if TWO_LEVEL.contains(&last_two.as_str()) { 3 } else { 2 };
    labels[n.saturating_sub(take)..].join(".")
}

/// La parte con nombre del dominio registrable (`bancolombia` de `bancolombia.com.co`).
fn label(domain: &str) -> &str {
    domain.split('.').next().unwrap_or(domain)
}

/// Lleva a una forma comparable los trucos visuales más usados: dígitos por
/// letras, `rn` por `m`, `vv` por `w`, guiones, y letras de otros alfabetos
/// que se ven iguales a las latinas.
pub fn skeleton(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars().flat_map(char::to_lowercase) {
        let mapped = match c {
            '0' => 'o',
            '1' | 'ı' | 'ł' => 'l',
            '3' => 'e',
            '4' | '@' => 'a',
            '5' | '$' => 's',
            '7' => 't',
            'а' => 'a', // cirílica
            'е' => 'e',
            'о' | 'ο' => 'o', // cirílica y griega
            'р' => 'p',
            'с' => 'c',
            'х' => 'x',
            'у' => 'y',
            'і' | 'í' | 'ì' => 'i',
            'á' | 'à' => 'a',
            'é' | 'è' => 'e',
            'ó' | 'ò' => 'o',
            'ú' | 'ù' => 'u',
            'ñ' => 'n',
            '-' | '_' | '.' => continue,
            other => other,
        };
        out.push(mapped);
    }
    out.replace("rn", "m").replace("vv", "w").replace("cl", "d")
}

/// Distancia de edición (Levenshtein) entre dos cadenas cortas.
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != *cb);
            let best = (prev[j] + cost).min(prev[j + 1] + 1).min(cur[j] + 1);
            cur.push(best);
        }
        prev = cur;
    }
    prev[b.len()]
}

fn official(brands: &[Brand], domain: &str) -> bool {
    brands.iter().any(|b| b.domains.iter().any(|d| d == domain))
}

/// La marca a la que se parece un dominio que no es de ella.
fn lookalike<'a>(brands: &'a [Brand], domain: &str) -> Option<(&'a Brand, &'a str)> {
    let name = skeleton(label(domain));
    if name.len() < 4 {
        return None;
    }
    brands.iter().find_map(|b| {
        b.domains.iter().find_map(|d| {
            let official = skeleton(label(d));
            let close = name == official
                || (official.len() >= 6 && distance(&name, &official) <= 2)
                || (official.len() >= 5 && name.contains(&official));
            close.then_some((b, d.as_str()))
        })
    })
}

/// Revisa un enlace sin abrirlo. `extra` son dominios propios que también
/// deben protegerse (el de tu empresa, por ejemplo).
pub fn check_link(input: &str, extra: &[Brand]) -> Option<LinkReport> {
    let raw = input.trim().trim_end_matches(['.', ',', ';', ')', ']', '>', '"', '\'']);
    let with_scheme = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("http://{raw}")
    };
    let url = Url::parse(&with_scheme).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let mut all = brands();
    all.extend_from_slice(extra);
    let mut signals = Vec::new();

    if !url.username().is_empty() || url.password().is_some() {
        signals.push(signal(
            "link.userinfo",
            Severity::High,
            "El enlace esconde el destino real detrás de una @",
            format!(
                "todo lo que va antes de la @ ({}) se ignora; el sitio real es lo que sigue",
                url.username()
            ),
        ));
    }

    let (host, host_unicode) = match url.host() {
        Some(Host::Ipv4(ip)) => {
            signals.push(signal(
                "link.ip_host",
                Severity::High,
                "El enlace usa una dirección IP en vez de un dominio",
                ip.to_string(),
            ));
            (ip.to_string(), ip.to_string())
        }
        Some(Host::Ipv6(ip)) => {
            signals.push(signal(
                "link.ip_host",
                Severity::High,
                "El enlace usa una dirección IP en vez de un dominio",
                ip.to_string(),
            ));
            (ip.to_string(), ip.to_string())
        }
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            let (unicode, _) = idna::domain_to_unicode(&d);
            (d, unicode)
        }
        None => return None,
    };
    let domain = registrable(&host);
    let is_official = official(&all, &domain);

    if host.split('.').any(|l| l.starts_with("xn--")) {
        signals.push(signal(
            "link.punycode",
            Severity::High,
            "El dominio usa letras de otros alfabetos que se parecen a las latinas",
            format!("se escribe {host} y se ve como {host_unicode}"),
        ));
    }
    if url.scheme() == "http" && raw.contains("://") {
        signals.push(signal(
            "link.not_https",
            Severity::Low,
            "El enlace no usa https",
            raw.to_owned(),
        ));
    }
    if SHORTENERS.contains(&domain.as_str()) {
        signals.push(signal(
            "link.shortener",
            Severity::Medium,
            "Enlace acortado: no deja ver a dónde lleva",
            format!("{domain}; ábrelo en un expansor de enlaces antes de entrar"),
        ));
    }
    if let Some(tld) = host.rsplit('.').next().filter(|t| RISKY_TLDS.contains(t)) {
        signals.push(signal(
            "link.risky_tld",
            Severity::Low,
            "Extensión de dominio muy usada en estafas",
            format!(".{tld}"),
        ));
    }
    if !is_official {
        if let Some((brand, real)) = lookalike(&all, &unicode_or(&domain, &host_unicode)) {
            signals.push(signal(
                "link.lookalike",
                Severity::High,
                "El dominio se parece al de una marca, pero no es el suyo",
                format!("{domain} se parece a {real} ({})", brand.name),
            ));
        } else {
            // La marca aparece en un subdominio o en la ruta, no en el dominio.
            let rest = skeleton(&format!("{} {}", host.trim_end_matches(&domain), url.path()));
            if let Some((brand, real)) = all.iter().find_map(|b| {
                b.domains
                    .iter()
                    .find(|d| skeleton(label(d)).len() >= 4 && rest.contains(&skeleton(label(d))))
                    .map(|d| (b, d.as_str()))
            }) {
                signals.push(signal(
                    "link.brand_elsewhere",
                    Severity::High,
                    "El nombre de una marca aparece en el enlace, pero el sitio es otro",
                    format!("menciona {} ({real}) y el dominio real es {domain}", brand.name),
                ));
            }
        }
        let path = url.path().to_ascii_lowercase();
        if let Some(word) = LOGIN_WORDS.iter().find(|w| path.contains(*w) || host.contains(*w)) {
            signals.push(signal(
                "link.login_words",
                Severity::Medium,
                "Pide iniciar sesión o «verificar» en un sitio que no es de la marca",
                format!("«{word}» en {domain}"),
            ));
        }
    }
    if host.split('.').count() > 4 {
        signals.push(signal(
            "link.many_subdomains",
            Severity::Low,
            "Demasiados subdominios",
            host.clone(),
        ));
    }
    if url.as_str().matches('%').count() > 6 || url.as_str().len() > 200 {
        signals.push(signal(
            "link.obfuscated",
            Severity::Low,
            "Enlace muy largo o codificado",
            format!("{} caracteres", url.as_str().len()),
        ));
    }

    let risk = if is_official && signals.iter().all(|s| s.severity < Severity::High) {
        Risk::Low
    } else {
        risk(&signals)
    };
    Some(LinkReport {
        input: raw.to_owned(),
        host,
        host_unicode,
        registrable: domain,
        signals,
        risk,
    })
}

fn unicode_or(domain: &str, host_unicode: &str) -> String {
    let (unicode, _) = idna::domain_to_unicode(domain);
    if unicode.is_empty() {
        registrable(host_unicode)
    } else {
        unicode
    }
}

/// Frases de ingeniería social. Español e inglés, en minúsculas y sin tildes.
/// Una frase que termina en `*` es una raíz: «bloquead*» cuenta para
/// «bloqueada» y «bloqueado».
const PHRASES: [(&str, Severity, &str, &[&str]); 7] = [
    (
        "message.urgency",
        Severity::Medium,
        "Mete prisa",
        &[
            "urgente",
            "inmediatamente",
            "de inmediato",
            "hoy mismo",
            "ultimo aviso",
            "24 horas",
            "48 horas",
            "antes de que",
            "urgent",
            "immediately",
            "final notice",
            "within 24",
        ],
    ),
    (
        "message.threat",
        Severity::Medium,
        "Amenaza con bloqueos, multas o acciones legales",
        &[
            "bloquead*",
            "suspendid*",
            "cancelaremos",
            "sera cancelad",
            "embargo",
            "multa",
            "demanda",
            "proceso juridico",
            "captura",
            "reportado a centrales",
            "blocked",
            "suspended",
            "legal action",
        ],
    ),
    (
        "message.credentials",
        Severity::High,
        "Pide claves, códigos o datos de la tarjeta",
        &[
            "contrasena",
            "tu clave",
            "su clave",
            "datos bancarios",
            "clave dinamica",
            "codigo de verificacion",
            "codigo que te llego",
            "codigo sms",
            "token",
            "otp",
            "pin",
            "cvv",
            "numero de tarjeta",
            "password",
            "verification code",
        ],
    ),
    (
        "message.payment_change",
        Severity::High,
        "Pide pagar o cambiar la cuenta de pago",
        &[
            "nueva cuenta",
            "cambio de cuenta",
            "cambiamos de cuenta",
            "consigne",
            "consignar",
            "transfiera",
            "transferir",
            "pago pendiente",
            "factura vencida",
            "deuda pendiente",
            "gift card",
            "tarjeta de regalo",
            "bitcoin",
            "usdt",
            "new account",
            "wire",
        ],
    ),
    (
        "message.prize",
        Severity::Medium,
        "Promete premios o dinero fácil",
        &[
            "ganaste",
            "ganador",
            "felicidades",
            "premio",
            "sorteo",
            "reclama tu",
            "bono",
            "subsidio",
            "devolucion de",
            "you won",
            "congratulations",
            "claim your",
        ],
    ),
    (
        "message.secrecy",
        Severity::Medium,
        "Pide guardar el secreto o saltarse los canales normales",
        &[
            "no le digas",
            "confidencial",
            "no comentes",
            "por este medio",
            "no llames",
            "solo por whatsapp",
            "keep this between",
        ],
    ),
    (
        "message.authority",
        Severity::Low,
        "Se presenta como autoridad o entidad",
        &[
            "dian",
            "fiscalia",
            "policia",
            "registraduria",
            "juzgado",
            "simit",
            "gerente",
            "soporte tecnico",
            "area de seguridad",
        ],
    ),
];

fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'á' | 'à' => 'a',
            'é' | 'è' => 'e',
            'í' | 'ì' => 'i',
            'ó' | 'ò' => 'o',
            'ú' | 'ù' | 'ü' => 'u',
            other => other,
        })
        .collect()
}

/// Busca la frase como palabra suelta (no dentro de otra palabra). Devuelve
/// la posición y el largo de lo encontrado.
fn find_word(haystack: &str, phrase: &str) -> Option<(usize, usize)> {
    let (needle, root) = match phrase.strip_suffix('*') {
        Some(n) => (n, true),
        None => (phrase, false),
    };
    let mut from = 0;
    while let Some(i) = haystack[from..].find(needle) {
        let start = from + i;
        let end = start + needle.len();
        let before = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let after = root || haystack[end..].chars().next().is_none_or(|c| !c.is_alphanumeric());
        if before && after {
            return Some((start, needle.len()));
        }
        from = end;
    }
    None
}

/// Saca los enlaces de un texto: con esquema, con www. o con forma de dominio.
pub fn extract_links(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for token in text.split(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '(' | ')' | '[' | ']')) {
        let t = token.trim_matches(|c: char| matches!(c, '.' | ',' | ';' | ':' | '!' | '?' | '\'' | '*'));
        let looks = t.contains("://")
            || t.starts_with("www.")
            || (t.contains('.')
                && !t.contains('@')
                && t.split('/').next().is_some_and(|h| {
                    let labels: Vec<&str> = h.split('.').collect();
                    labels.len() >= 2
                        && labels.iter().all(|l| !l.is_empty())
                        && labels
                            .last()
                            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
                }));
        if looks && !out.iter().any(|o| o == t) {
            out.push(t.to_owned());
        }
        if out.len() >= 20 {
            break;
        }
    }
    out
}

/// Revisa el texto de un mensaje (correo, SMS, WhatsApp) y sus enlaces.
pub fn check_message(text: &str, extra: &[Brand]) -> MessageReport {
    let folded = fold(text);
    let mut signals = Vec::new();
    for (id, severity, title, phrases) in PHRASES {
        if let Some((at, len)) = phrases.iter().find_map(|p| find_word(&folded, p)) {
            // Muestra la frase en contexto, con unas palabras alrededor.
            let start = folded[..at].char_indices().rev().nth(30).map_or(0, |(i, _)| i);
            let end = folded[at..]
                .char_indices()
                .nth(folded[at..at + len].chars().count() + 30)
                .map_or(folded.len(), |(i, _)| at + i);
            let snippet = folded[start..end].split_whitespace().collect::<Vec<_>>().join(" ");
            signals.push(signal(id, severity, title, format!("«…{snippet}…»")));
        }
    }
    let links: Vec<LinkReport> = extract_links(text)
        .iter()
        .filter_map(|l| check_link(l, extra))
        .collect();
    let mut all: Vec<Signal> = signals.clone();
    all.extend(links.iter().flat_map(|l| l.signals.iter().cloned()));
    let mut level = risk(&all);
    if let Some(worst) = links.iter().map(|l| l.risk).max() {
        level = level.max(worst);
    }
    MessageReport {
        links,
        signals,
        risk: level,
        brands_version: brands_version(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(r: &LinkReport) -> Vec<&'static str> {
        r.signals.iter().map(|s| s.id).collect()
    }

    fn link(s: &str) -> LinkReport {
        check_link(s, &[]).unwrap_or_else(|| LinkReport {
            input: String::new(),
            host: String::new(),
            host_unicode: String::new(),
            registrable: String::new(),
            signals: vec![],
            risk: Risk::Low,
        })
    }

    #[test]
    fn official_domains_are_low_risk() {
        for ok in [
            "https://www.bancolombia.com/personas",
            "https://muisca.dian.gov.co/",
            "nequi.com.co",
        ] {
            let r = link(ok);
            assert_eq!(r.risk, Risk::Low, "{ok}: {:?}", r.signals);
        }
    }

    #[test]
    fn catches_lookalike_domains() {
        for bad in [
            "https://bancoIombia.com/login",
            "https://bancolombla.com",
            "https://banc0lombia-seguro.top/x",
            "http://davivienda-pagos.com",
        ] {
            let r = link(bad);
            assert!(ids(&r).contains(&"link.lookalike"), "{bad}: {:?}", r.signals);
            assert_eq!(r.risk, Risk::High, "{bad}");
        }
    }

    #[test]
    fn catches_brand_in_subdomain_and_userinfo() {
        let r = link("https://bancolombia.com.verificacion-cuenta.xyz/personas/login");
        assert_eq!(r.registrable, "verificacion-cuenta.xyz");
        assert!(ids(&r).contains(&"link.brand_elsewhere"), "{:?}", r.signals);
        assert!(ids(&r).contains(&"link.risky_tld"));
        let r = link("https://www.nequi.com.co@203.0.113.9/ingreso");
        assert!(ids(&r).contains(&"link.userinfo"));
        assert!(ids(&r).contains(&"link.ip_host"));
    }

    #[test]
    fn shows_homoglyphs() {
        // «аpple» con la «а» cirílica.
        let r = link("https://xn--pple-43d.com/id");
        assert!(ids(&r).contains(&"link.punycode"));
        assert!(r.host_unicode.contains("аpple"));
        assert!(ids(&r).contains(&"link.lookalike"), "{:?}", r.signals);
    }

    #[test]
    fn protects_your_own_domain() {
        let mine = [Brand {
            name: "Mi empresa".into(),
            domains: vec!["induretros.com".into()],
        }];
        let r = check_link("https://induretr0s.com/pedido", &mine);
        assert!(r.is_some_and(|r| r.signals.iter().any(|s| s.id == "link.lookalike")));
    }

    #[test]
    fn reads_a_typical_scam_message() {
        let text = "BANCOLOMBIA: Su cuenta sera BLOQUEADA hoy mismo. Para evitarlo ingrese su clave dinamica en bancolombia-alertas.top/validar antes de 24 horas.";
        let r = check_message(text, &[]);
        let ids: Vec<_> = r.signals.iter().map(|s| s.id).collect();
        assert!(ids.contains(&"message.urgency"));
        assert!(ids.contains(&"message.threat"));
        assert!(ids.contains(&"message.credentials"));
        assert_eq!(r.links.len(), 1);
        assert_eq!(r.links[0].registrable, "bancolombia-alertas.top");
        assert_eq!(r.risk, Risk::High);
        assert!(r.signals.iter().all(|s| s.evidence.starts_with('«')));
    }

    #[test]
    fn a_normal_message_stays_low() {
        let r = check_message(
            "Hola, ¿nos vemos mañana a las 3 en la oficina? Te mando el acta por correo.",
            &[],
        );
        assert_eq!(r.risk, Risk::Low);
        assert!(r.links.is_empty());
        assert!(r.signals.is_empty());
    }

    #[test]
    fn does_not_match_inside_other_words() {
        // «pin» dentro de «spinner» o «pintura» no cuenta.
        let r = check_message("Compré pintura y un spinner para el niño", &[]);
        assert!(r.signals.is_empty(), "{:?}", r.signals);
    }

    #[test]
    fn extracts_links_without_scheme() {
        let found = extract_links("Entra a www.ejemplo.com o a pago-rapido.xyz/ya. Mi correo es ana@ejemplo.com.");
        assert_eq!(found, vec!["www.ejemplo.com", "pago-rapido.xyz/ya"]);
    }

    #[test]
    fn brand_list_is_versioned() {
        assert_ne!(brands_version(), "desconocida");
        assert!(brands().len() > 20);
    }
}
