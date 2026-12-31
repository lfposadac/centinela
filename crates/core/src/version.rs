//! Comparación de versiones como las anuncian los servidores y las registra la
//! NVD: `2.4.49`, `1.1.1k`, `1.0.2zd`, `8.1.2-1ubuntu2`.
//!
//! Se parte en segmentos de dígitos y de letras; los números se comparan como
//! números y las letras en orden alfabético. Si una versión es prefijo de la
//! otra, la más corta es la menor (`1.1.1` < `1.1.1k`).

use std::cmp::Ordering;

#[derive(Debug, PartialEq, Eq)]
enum Part<'a> {
    Num(u64),
    Alpha(&'a str),
}

fn part(s: &str, digit: bool) -> Part<'_> {
    if digit {
        // Un número absurdo se satura en vez de fallar.
        Part::Num(s.parse().unwrap_or(u64::MAX))
    } else {
        Part::Alpha(s)
    }
}

fn parts(v: &str) -> Vec<Part<'_>> {
    let mut out = Vec::new();
    // Inicio y tipo (dígito o letra) del segmento en curso.
    let mut current: Option<(usize, bool)> = None;
    for (i, c) in v.char_indices() {
        let kind = if c.is_ascii_digit() {
            Some(true)
        } else if c.is_ascii_alphabetic() {
            Some(false)
        } else {
            None
        };
        match current {
            Some((_, d)) if Some(d) == kind => {}
            Some((s, d)) => {
                out.push(part(&v[s..i], d));
                current = kind.map(|k| (i, k));
            }
            None => current = kind.map(|k| (i, k)),
        }
    }
    if let Some((s, d)) = current {
        out.push(part(&v[s..], d));
    }
    out
}

/// La versión de origen, sin la marca de compilación de una distribución:
/// `7.4.3-4ubuntu2.19` → `7.4.3`. Devuelve también si había marca.
pub fn upstream(v: &str) -> (&str, bool) {
    match v.find(['-', '+', '~']) {
        Some(i) => (&v[..i], true),
        None => (v, false),
    }
}

pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parts(a), parts(b));
    for (x, y) in a.iter().zip(b.iter()) {
        let o = match (x, y) {
            (Part::Num(x), Part::Num(y)) => x.cmp(y),
            (Part::Alpha(x), Part::Alpha(y)) => x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()),
            // `1.0.2` frente a `1.0.beta`: el número es posterior.
            (Part::Num(_), Part::Alpha(_)) => Ordering::Greater,
            (Part::Alpha(_), Part::Num(_)) => Ordering::Less,
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn compares_numbers_as_numbers() {
        assert_eq!(compare("2.4.49", "2.4.5"), Greater);
        assert_eq!(compare("1.20.1", "1.20.1"), Equal);
        assert_eq!(compare("8.1.29", "8.10.0"), Less);
        assert_eq!(compare("10", "9.9.9"), Greater);
    }

    #[test]
    fn openssl_letters_come_after_the_bare_version() {
        assert_eq!(compare("1.1.1", "1.1.1k"), Less);
        assert_eq!(compare("1.1.1k", "1.1.1n"), Less);
        assert_eq!(compare("1.0.2z", "1.0.2za"), Less);
        assert_eq!(compare("1.0.2zd", "1.0.2n"), Greater);
        assert_eq!(compare("1.1.1K", "1.1.1k"), Equal);
    }

    #[test]
    fn strips_distribution_builds() {
        assert_eq!(upstream("7.4.3-4ubuntu2.19"), ("7.4.3", true));
        assert_eq!(upstream("1.18.0"), ("1.18.0", false));
        assert_eq!(upstream("2.4.57+deb12"), ("2.4.57", true));
    }

    #[test]
    fn never_panics_on_odd_input() {
        for v in ["", ".", "..1", "99999999999999999999999", "á.1", "1..2"] {
            let _ = compare(v, "1.0");
            let _ = upstream(v);
        }
        assert_eq!(compare("99999999999999999999999", "1"), Greater);
    }
}
