//! Software y versión que un servidor anuncia en sus cabeceras
//! (`Server: Apache/2.4.49 (Unix)`, `X-Powered-By: PHP/8.1.2`).
//!
//! Con el producto y la versión se buscan los CVE que les aplican (tabla de
//! datos, fase siguiente) y esos CVE se priorizan con el catálogo KEV.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Software {
    /// En minúsculas: `apache`, `nginx`, `php`.
    pub product: String,
    pub version: String,
}

/// Extrae los pares producto/versión de un valor de cabecera. Ignora los
/// comentarios entre paréntesis y los productos sin versión.
pub fn parse(header: &str) -> Vec<Software> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut clean = String::with_capacity(header.len());
    for c in header.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => clean.push(c),
            _ => {}
        }
    }
    for token in clean.split(|c: char| c.is_whitespace() || c == ',') {
        let Some((name, version)) = token.split_once('/') else {
            continue;
        };
        let version: String = version
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        let valid_name = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        if valid_name && version.starts_with(|c: char| c.is_ascii_digit()) {
            out.push(Software {
                product: name.to_ascii_lowercase(),
                version,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &str, v: &str) -> Software {
        Software {
            product: p.into(),
            version: v.into(),
        }
    }

    #[test]
    fn reads_product_and_version() {
        assert_eq!(
            parse("Apache/2.4.49 (Unix) OpenSSL/1.1.1k"),
            vec![s("apache", "2.4.49"), s("openssl", "1.1.1k")]
        );
        assert_eq!(parse("nginx/1.25.3"), vec![s("nginx", "1.25.3")]);
        assert_eq!(parse("PHP/8.1.2-1ubuntu2.14"), vec![s("php", "8.1.2-1ubuntu2.14")]);
        assert_eq!(parse("Microsoft-IIS/10.0"), vec![s("microsoft-iis", "10.0")]);
    }

    #[test]
    fn ignores_what_has_no_version() {
        assert!(parse("nginx").is_empty());
        assert!(parse("cloudflare").is_empty());
        assert!(
            parse("Apache (Debian/12)").is_empty(),
            "lo que está entre paréntesis es un comentario"
        );
        assert!(parse("weird/abc").is_empty());
        assert!(parse("").is_empty());
    }
}
