//! Objetivos y direcciones permitidas.
//!
//! Un objetivo se identifica por su origen (esquema, host y puerto). Antes de
//! conectar se resuelve el host y se descartan las direcciones que no son
//! internet pública, para que nadie use a Centinela contra una red interna
//! (SSRF) ni contra los metadatos de la nube. Se conecta a la IP validada, sin
//! volver a resolver, para que un cambio de DNS entre la validación y la
//! conexión (DNS rebinding) no sirva.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("la dirección no es una URL válida")]
    InvalidUrl,
    #[error("solo se revisan objetivos por https")]
    NotHttps,
    #[error("la URL no puede llevar usuario ni contraseña")]
    Credentials,
    #[error("el objetivo debe ser un nombre de dominio, no una IP")]
    IpLiteral,
    #[error("el nombre no es un dominio público")]
    NotPublicName,
    #[error("el nombre no resuelve a ninguna dirección")]
    NoAddresses,
    #[error("el nombre resuelve a una dirección no pública ({0})")]
    ForbiddenAddress(IpAddr),
}

/// Origen normalizado: `https://host[:puerto]`, con el host en minúsculas y en
/// ASCII (punycode).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Origin {
    host: String,
    port: u16,
}

impl Origin {
    /// Interpreta lo que escribe el usuario. Acepta una URL con ruta (se queda
    /// con el origen) o solo el dominio.
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        let input = input.trim();
        let with_scheme = if input.contains("://") {
            input.to_owned()
        } else {
            format!("https://{input}")
        };
        let url = Url::parse(&with_scheme).map_err(|_| TargetError::InvalidUrl)?;
        if url.scheme() != "https" {
            return Err(TargetError::NotHttps);
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(TargetError::Credentials);
        }
        let host = match url.host() {
            Some(Host::Domain(d)) => d.trim_end_matches('.').to_ascii_lowercase(),
            Some(Host::Ipv4(_) | Host::Ipv6(_)) => return Err(TargetError::IpLiteral),
            None => return Err(TargetError::InvalidUrl),
        };
        if !is_public_name(&host) {
            return Err(TargetError::NotPublicName);
        }
        Ok(Self {
            host,
            port: url.port_or_known_default().unwrap_or(443),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// URL de una ruta dentro del origen.
    pub fn url(&self, path: &str) -> String {
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        format!("{self}{path}")
    }

    /// Si una URL (por ejemplo, el destino de una redirección) es del mismo origen.
    pub fn contains(&self, url: &str) -> bool {
        Self::parse(url).is_ok_and(|o| &o == self)
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.port == 443 {
            write!(f, "https://{}", self.host)
        } else {
            write!(f, "https://{}:{}", self.host, self.port)
        }
    }
}

/// Un nombre con al menos un punto y sin sufijos que nunca son internet
/// pública (RFC 6761, RFC 6762, RFC 8375).
fn is_public_name(host: &str) -> bool {
    const INTERNAL: [&str; 7] = ["localhost", "local", "internal", "home.arpa", "intranet", "lan", "corp"];
    if !host.contains('.') || host.len() > 253 {
        return false;
    }
    !INTERNAL.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// Si una dirección es internet pública enrutable.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // incluye 169.254.169.254, metadatos de la nube
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..128).contains(&b)) // CGNAT, RFC 6598
        || (a == 192 && b == 0 && c == 0) // asignaciones de protocolo, RFC 6890
        || (a == 198 && (b == 18 || b == 19)) // pruebas de rendimiento, RFC 2544
        || a >= 240) // reservadas
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00 // únicas locales, RFC 4193
        || (s[0] & 0xffc0) == 0xfe80 // link-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentación
        || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64 (puede llevar a IPv4 internas)
        || (s[0] == 0x2002) // 6to4 (idem)
        || (s[0] == 0x2001 && s[1] == 0) // Teredo
        || s[0] == 0) // reservadas, incluidas IPv4 compatibles
}

/// Resuelve nombres. La implementación real usa el resolvedor del sistema; las
/// pruebas usan una tabla fija.
pub trait Resolver {
    fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, TargetError>;
}

/// Resuelve el origen y devuelve la dirección a la que se conectará. Si alguna
/// de las direcciones no es pública, rechaza el objetivo completo: un nombre
/// que mezcla direcciones públicas e internas es sospechoso.
pub fn resolve_public(origin: &Origin, resolver: &impl Resolver) -> Result<IpAddr, TargetError> {
    let addrs = resolver.lookup(origin.host())?;
    let first = *addrs.first().ok_or(TargetError::NoAddresses)?;
    if let Some(bad) = addrs.iter().find(|ip| !is_public(**ip)) {
        return Err(TargetError::ForbiddenAddress(*bad));
    }
    Ok(first)
}

/// Un origen ya validado junto con la IP a la que se conectará. Solo se obtiene
/// con [`pin`]: así ninguna conexión puede saltarse la validación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    origin: Origin,
    ip: IpAddr,
}

impl Pinned {
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// Solo para pruebas con servidores locales: se salta la validación.
    #[cfg(test)]
    pub(crate) fn unchecked(origin: Origin, ip: IpAddr) -> Self {
        Self { origin, ip }
    }
}

/// Resuelve y valida el origen, y fija la IP para todas las conexiones de una
/// revisión.
pub fn pin(origin: Origin, resolver: &impl Resolver) -> Result<Pinned, TargetError> {
    let ip = resolve_public(&origin, resolver)?;
    Ok(Pinned { origin, ip })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Table(HashMap<&'static str, Vec<IpAddr>>);

    impl Resolver for Table {
        fn lookup(&self, host: &str) -> Result<Vec<IpAddr>, TargetError> {
            Ok(self.0.get(host).cloned().unwrap_or_default())
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn normalizes_to_the_origin() {
        let o = Origin::parse("  Tienda.Example.COM./productos?x=1 ").map_err(|e| e.to_string());
        assert_eq!(
            o.as_ref().map(ToString::to_string),
            Ok("https://tienda.example.com".to_owned())
        );
        let o = Origin::parse("https://api.example.com:8443/v1");
        assert_eq!(
            o.map(|o| (o.host().to_owned(), o.port())),
            Ok(("api.example.com".to_owned(), 8443))
        );
        assert_eq!(
            Origin::parse("https://bücher.example").map(|o| o.host().to_owned()),
            Ok("xn--bcher-kva.example".to_owned())
        );
    }

    #[test]
    fn rejects_what_is_not_a_public_https_name() {
        let cases = [
            ("http://example.com", TargetError::NotHttps),
            ("ftp://example.com", TargetError::NotHttps),
            ("https://user:pass@example.com", TargetError::Credentials),
            ("https://10.0.0.1", TargetError::IpLiteral),
            ("https://[::1]", TargetError::IpLiteral),
            ("https://169.254.169.254/latest/meta-data", TargetError::IpLiteral),
            ("https://localhost", TargetError::NotPublicName),
            ("https://app.localhost", TargetError::NotPublicName),
            ("https://nas.local", TargetError::NotPublicName),
            ("https://router.home.arpa", TargetError::NotPublicName),
            ("https://intranet", TargetError::NotPublicName),
            ("https://", TargetError::InvalidUrl),
        ];
        for (input, want) in cases {
            assert_eq!(Origin::parse(input), Err(want), "{input}");
        }
    }

    #[test]
    fn classifies_addresses() {
        for public in [
            "93.184.215.14",
            "8.8.8.8",
            "2606:2800:21f:cb07:6820:80da:af6b:8b2c",
            "100.128.0.1",
        ] {
            assert!(is_public(ip(public)), "{public} es pública");
        }
        for internal in [
            "0.0.0.0",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::1",
            "2001:0:4136:e378::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip(internal)), "{internal} no es pública");
        }
    }

    #[test]
    fn resolution_rejects_internal_addresses_even_mixed_with_public_ones() {
        let table = Table(HashMap::from([
            ("ok.example.com", vec![ip("93.184.215.14")]),
            ("metadata.example.com", vec![ip("169.254.169.254")]),
            ("mixed.example.com", vec![ip("93.184.215.14"), ip("10.0.0.5")]),
        ]));
        let at = |h: &str| Origin::parse(h).and_then(|o| resolve_public(&o, &table));
        assert_eq!(at("ok.example.com"), Ok(ip("93.184.215.14")));
        assert_eq!(
            at("metadata.example.com"),
            Err(TargetError::ForbiddenAddress(ip("169.254.169.254")))
        );
        assert_eq!(
            at("mixed.example.com"),
            Err(TargetError::ForbiddenAddress(ip("10.0.0.5")))
        );
        assert_eq!(at("nothing.example.com"), Err(TargetError::NoAddresses));
    }

    #[test]
    fn redirects_stay_in_the_same_origin() {
        let Ok(o) = Origin::parse("https://tienda.example.com") else {
            return;
        };
        assert!(o.contains("https://tienda.example.com/login"));
        assert!(o.contains("https://TIENDA.example.com:443/"));
        assert!(!o.contains("https://tienda.example.com:8443/"));
        assert!(!o.contains("https://evil.example.net/"));
        assert!(!o.contains("http://tienda.example.com/"));
        assert!(!o.contains("https://tienda.example.com.evil.test/"));
        assert_eq!(o.url(".well-known/x"), "https://tienda.example.com/.well-known/x");
    }

    #[test]
    fn pin_keeps_the_validated_address_and_refuses_internal_ones() {
        let public: IpAddr = "93.184.216.34".parse().unwrap();
        let table = Table(HashMap::from([
            ("example.com", vec![public]),
            ("interno.example.com", vec!["10.0.0.7".parse().unwrap()]),
        ]));
        let p = pin(Origin::parse("example.com").unwrap(), &table).unwrap();
        assert_eq!(p.ip(), public);
        assert_eq!(p.origin().host(), "example.com");
        assert!(matches!(
            pin(Origin::parse("interno.example.com").unwrap(), &table),
            Err(TargetError::ForbiddenAddress(_))
        ));
    }
}
