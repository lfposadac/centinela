//! Hallazgos: qué se encontró, qué tan grave es y cómo se arregla.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Una cabecera tal como llegó en la respuesta, con los valores secretos ya tapados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub name: String,
    pub value: String,
}

/// Valores más largos se recortan: la evidencia es para leerla, no un volcado.
pub const MAX_OBSERVED_LEN: usize = 300;

/// Cabeceras cuyo valor nunca se guarda: pueden llevar una sesión o una credencial.
const SECRET_HEADERS: [&str; 4] = ["authorization", "proxy-authorization", "cookie", "x-api-key"];

impl Observed {
    /// Copia la cabecera para la evidencia. De `Set-Cookie` guarda el nombre y los
    /// atributos, nunca el valor; de las cabeceras de credenciales, solo el nombre.
    pub fn new(name: &str, value: &str) -> Self {
        let value = if name.eq_ignore_ascii_case("set-cookie") {
            let (pair, attrs) = value.split_once(';').unwrap_or((value, ""));
            let cookie = pair.split('=').next().unwrap_or("").trim();
            if attrs.trim().is_empty() {
                format!("{cookie}=[oculto]")
            } else {
                format!("{cookie}=[oculto];{attrs}")
            }
        } else if SECRET_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            "[oculto]".to_owned()
        } else {
            value.trim().to_owned()
        };
        let value = match value.char_indices().nth(MAX_OBSERVED_LEN) {
            Some((cut, _)) => format!("{}…", &value[..cut]),
            None => value,
        };
        Self {
            name: name.trim().to_owned(),
            value,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Identificador estable de la revisión, p. ej. `headers.hsts.missing`.
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    /// Lo que se vio, en una frase. Nunca incluye valores secretos.
    pub evidence: String,
    /// Las cabeceras exactas que respaldan el hallazgo. Vacío cuando el hallazgo
    /// es una ausencia (la cabecera no vino).
    pub observed: Vec<Observed>,
    pub fix: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_keeps_cookie_or_credential_values() {
        let c = Observed::new("Set-Cookie", "session=s3cr3t; Path=/; HttpOnly");
        assert_eq!(c.value, "session=[oculto]; Path=/; HttpOnly");
        assert_eq!(Observed::new("set-cookie", "token=abc").value, "token=[oculto]");
        for h in ["Authorization", "cookie", "X-Api-Key"] {
            assert_eq!(Observed::new(h, "Bearer s3cr3t").value, "[oculto]", "{h}");
        }
    }

    #[test]
    fn keeps_other_headers_as_received_but_bounded() {
        assert_eq!(Observed::new("Server", " Apache/2.4.49 ").value, "Apache/2.4.49");
        let long = "a".repeat(MAX_OBSERVED_LEN + 50);
        let v = Observed::new("Content-Security-Policy", &long).value;
        assert_eq!(v.chars().count(), MAX_OBSERVED_LEN + 1);
        assert!(v.ends_with('…'));
        // Recortar no parte un carácter de varios bytes.
        let accents = "é".repeat(MAX_OBSERVED_LEN + 1);
        assert!(Observed::new("X", &accents).value.ends_with('…'));
    }
}
