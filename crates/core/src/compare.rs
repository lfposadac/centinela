//! Comparación entre dos revisiones del mismo origen: qué se corrigió, qué
//! sigue abierto y qué apareció.
//!
//! Dos hallazgos son el mismo si tienen el mismo identificador y la misma
//! evidencia: un HSTS que pasó de 60 a 3600 segundos sigue siendo un HSTS
//! corto, pero es otro hallazgo, porque cambió lo que se vio.

use std::collections::HashSet;

use crate::findings::Finding;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Comparison {
    pub fixed: Vec<Finding>,
    pub still_open: Vec<Finding>,
    pub new: Vec<Finding>,
}

fn key(f: &Finding) -> (&'static str, &str) {
    (f.id, f.evidence.as_str())
}

pub fn compare(previous: &[Finding], current: &[Finding]) -> Comparison {
    let before: HashSet<_> = previous.iter().map(key).collect();
    let now: HashSet<_> = current.iter().map(key).collect();
    Comparison {
        fixed: previous.iter().filter(|f| !now.contains(&key(f))).cloned().collect(),
        still_open: current.iter().filter(|f| before.contains(&key(f))).cloned().collect(),
        new: current.iter().filter(|f| !before.contains(&key(f))).cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headers::{Headers, check};

    fn scan(headers: &[(&str, &str)]) -> Vec<Finding> {
        check(&Headers(headers.to_vec()))
    }

    #[test]
    fn sorts_findings_into_fixed_open_and_new() {
        let before = scan(&[("Server", "nginx/1.18.0")]);
        let after = scan(&[("Strict-Transport-Security", "max-age=60"), ("Server", "nginx/1.18.0")]);
        let c = compare(&before, &after);
        let ids = |v: &[Finding]| v.iter().map(|f| f.id).collect::<Vec<_>>();
        assert!(ids(&c.fixed).contains(&"headers.hsts.missing"));
        assert!(ids(&c.new).contains(&"headers.hsts.short"));
        assert!(ids(&c.still_open).contains(&"headers.version_disclosure"));
        assert!(!ids(&c.still_open).contains(&"headers.hsts.missing"));
    }

    #[test]
    fn a_change_in_what_was_seen_counts_as_a_new_finding() {
        let c = compare(
            &scan(&[("Strict-Transport-Security", "max-age=60")]),
            &scan(&[("Strict-Transport-Security", "max-age=3600")]),
        );
        assert!(c.fixed.iter().any(|f| f.id == "headers.hsts.short"));
        assert!(c.new.iter().any(|f| f.id == "headers.hsts.short"));
    }

    #[test]
    fn identical_scans_have_nothing_fixed_or_new() {
        let s = scan(&[]);
        let c = compare(&s, &s);
        assert!(c.fixed.is_empty() && c.new.is_empty());
        assert_eq!(c.still_open.len(), s.len());
    }
}
