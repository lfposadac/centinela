//! Vulnerabilidades conocidas del software que anuncia un servidor.
//!
//! Cruza el producto y la versión de [`crate::software`] con la tabla de CVE
//! que publica la NVD (`data/cve/web-software.json`, la actualiza
//! `scripts/update-data.py`) y prioriza con el catálogo KEV ([`crate::kev`]).
//!
//! Es una sospecha por versión anunciada, no una prueba: las distribuciones
//! (Debian, Ubuntu, RHEL) aplican los parches sin cambiar el número, y algunas
//! fallas solo aplican en un sistema operativo o con un módulo activo. Por eso
//! cada resultado lo dice y guarda la versión de las dos fuentes que usó.

use std::cmp::{Ordering, Reverse};

use serde::Deserialize;

use crate::kev::{self, Catalog, Priority};
use crate::software::Software;
use crate::version::{compare, upstream};

#[derive(Debug, thiserror::Error)]
#[error("la tabla de CVE no tiene el formato esperado: {0}")]
pub struct ParseError(#[from] serde_json::Error);

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
pub struct Range {
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub start_including: Option<String>,
    #[serde(default)]
    pub start_excluding: Option<String>,
    #[serde(default)]
    pub end_including: Option<String>,
    #[serde(default)]
    pub end_excluding: Option<String>,
    /// Sistemas operativos en los que aplica (`microsoft:windows`); vacío si en todos.
    #[serde(default)]
    pub on: Vec<String>,
}

impl Range {
    pub fn contains(&self, v: &str) -> bool {
        if let Some(exact) = &self.version {
            return compare(v, exact) == Ordering::Equal;
        }
        let ok = |bound: &Option<String>, accept: &[Ordering]| {
            bound.as_ref().is_none_or(|b| accept.contains(&compare(v, b)))
        };
        let bounded = self.start_including.is_some()
            || self.start_excluding.is_some()
            || self.end_including.is_some()
            || self.end_excluding.is_some();
        bounded
            && ok(&self.start_including, &[Ordering::Greater, Ordering::Equal])
            && ok(&self.start_excluding, &[Ordering::Greater])
            && ok(&self.end_including, &[Ordering::Less, Ordering::Equal])
            && ok(&self.end_excluding, &[Ordering::Less])
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Vuln {
    pub cve: String,
    pub product: String,
    #[serde(default)]
    pub cvss: Option<f32>,
    pub published: String,
    pub ranges: Vec<Range>,
}

#[derive(Debug, Deserialize)]
pub struct Table {
    pub source: String,
    /// Fecha de generación: la versión de la tabla que se guarda en cada resultado.
    pub generated: String,
    vulnerabilities: Vec<Vuln>,
}

impl Table {
    pub fn parse(json: &[u8]) -> Result<Self, ParseError> {
        Ok(serde_json::from_slice(json)?)
    }

    pub fn len(&self) -> usize {
        self.vulnerabilities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vulnerabilities.is_empty()
    }
}

/// Una vulnerabilidad que le aplicaría a la versión anunciada.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub cve: String,
    pub cvss: Option<f32>,
    pub priority: Priority,
    /// Nombre de la falla según CISA, si está en KEV.
    pub kev_name: Option<String>,
    /// Sistemas operativos a los que se limita; vacío si aplica en todos.
    pub only_on: Vec<String>,
}

/// Resultado para un producto, con las versiones de las fuentes usadas.
#[derive(Debug, Clone, PartialEq)]
pub struct Assessment {
    pub product: String,
    pub version: String,
    /// La versión traía la marca de una distribución (`-4ubuntu2`): es probable
    /// que tenga parches que el número no refleja.
    pub distro_build: bool,
    pub matches: Vec<Match>,
    pub table_generated: String,
    pub kev_version: String,
}

pub fn assess(table: &Table, catalog: &Catalog, sw: &Software) -> Assessment {
    let (version, distro_build) = upstream(&sw.version);
    let mut matches: Vec<Match> = table
        .vulnerabilities
        .iter()
        .filter(|v| v.product == sw.product)
        .filter_map(|v| {
            let hits: Vec<&Range> = v.ranges.iter().filter(|r| r.contains(version)).collect();
            if hits.is_empty() {
                return None;
            }
            // Si algún rango aplica en cualquier sistema, no se limita.
            let only_on = if hits.iter().any(|r| r.on.is_empty()) {
                Vec::new()
            } else {
                let mut on: Vec<String> = hits.iter().flat_map(|r| r.on.iter().cloned()).collect();
                on.sort();
                on.dedup();
                on
            };
            Some(Match {
                cve: v.cve.clone(),
                cvss: v.cvss,
                priority: kev::priority(catalog, &v.cve, v.cvss.unwrap_or(0.0)),
                kev_name: catalog.get(&v.cve).map(|e| e.vulnerability_name.clone()),
                only_on,
            })
        })
        .collect();
    matches.sort_by(|a, b| {
        Reverse(a.priority)
            .cmp(&Reverse(b.priority))
            .then_with(|| b.cve.cmp(&a.cve))
    });
    Assessment {
        product: sw.product.clone(),
        version: sw.version.clone(),
        distro_build,
        matches,
        table_generated: table.generated.clone(),
        kev_version: catalog.version.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sw(product: &str, version: &str) -> Software {
        Software {
            product: product.into(),
            version: version.into(),
        }
    }

    const KEV: &str = r#"{"catalogVersion":"2026.12.31","dateReleased":"2026-12-31T00:00:00Z","vulnerabilities":[
      {"cveID":"CVE-2021-41773","vendorProject":"Apache","product":"HTTP Server","vulnerabilityName":"Apache HTTP Server Path Traversal Vulnerability","dateAdded":"2021-11-03","knownRansomwareCampaignUse":"Known"}]}"#;

    const TABLE: &str = r#"{"source":"prueba","generated":"2026-12-31T00:00:00Z","products":{},"vulnerabilities":[
      {"cve":"CVE-2021-41773","product":"apache","cvss":7.5,"published":"2021-10-05","ranges":[{"version":"2.4.49"}]},
      {"cve":"CVE-2021-42013","product":"apache","cvss":9.8,"published":"2021-10-07","ranges":[{"version":"2.4.49"},{"version":"2.4.50"}]},
      {"cve":"CVE-2023-0001","product":"apache","cvss":5.3,"published":"2023-01-01","ranges":[{"start_including":"2.4.0","end_excluding":"2.4.56"}]},
      {"cve":"CVE-2024-4577","product":"php","cvss":9.8,"published":"2024-06-09","ranges":[{"start_including":"8.1.0","end_excluding":"8.1.29","on":["microsoft:windows"]}]},
      {"cve":"CVE-2022-0778","product":"openssl","cvss":7.5,"published":"2022-03-15","ranges":[{"start_including":"1.1.0","end_excluding":"1.1.1n"}]}]}"#;

    fn fixtures() -> (Table, Catalog) {
        (
            Table::parse(TABLE.as_bytes()).unwrap(),
            Catalog::parse(KEV.as_bytes()).unwrap(),
        )
    }

    #[test]
    fn exploited_cves_come_first_and_keep_the_sources_versions() {
        let (t, c) = fixtures();
        let a = assess(&t, &c, &sw("apache", "2.4.49"));
        let ids: Vec<&str> = a.matches.iter().map(|m| m.cve.as_str()).collect();
        // Explotada (KEV, ransomware) antes que una crítica que no está en KEV.
        assert_eq!(ids, ["CVE-2021-41773", "CVE-2021-42013", "CVE-2023-0001"]);
        assert!(a.matches[0].priority.ransomware);
        assert_eq!(
            a.matches[0].kev_name.as_deref(),
            Some("Apache HTTP Server Path Traversal Vulnerability")
        );
        assert_eq!(a.kev_version, "2026.12.31");
        assert_eq!(a.table_generated, "2026-12-31T00:00:00Z");
    }

    #[test]
    fn respects_range_bounds() {
        let (t, c) = fixtures();
        assert!(assess(&t, &c, &sw("apache", "2.4.56")).matches.is_empty());
        assert_eq!(assess(&t, &c, &sw("apache", "2.4.55")).matches.len(), 1);
        assert_eq!(assess(&t, &c, &sw("openssl", "1.1.1k")).matches.len(), 1);
        assert!(assess(&t, &c, &sw("openssl", "1.1.1n")).matches.is_empty());
        assert!(assess(&t, &c, &sw("nginx", "1.0")).matches.is_empty());
    }

    #[test]
    fn says_when_a_flaw_needs_a_platform_or_the_build_has_patches() {
        let (t, c) = fixtures();
        let a = assess(&t, &c, &sw("php", "8.1.2-1ubuntu2.19"));
        assert!(a.distro_build);
        assert_eq!(a.matches[0].only_on, ["microsoft:windows"]);
    }

    #[test]
    fn an_unbounded_range_never_matches() {
        assert!(!Range::default().contains("1.0"));
    }

    // Los archivos que publica scripts/update-data.py: si cambian de forma, esta
    // prueba falla antes de que lleguen a la consola.
    #[test]
    fn the_published_data_parses_and_finds_known_cases() {
        let t = Table::parse(include_bytes!("../../../data/cve/web-software.json")).unwrap();
        let c = Catalog::parse(include_bytes!("../../../data/kev/known_exploited_vulnerabilities.json")).unwrap();
        assert!(t.len() > 500, "{}", t.len());
        assert!(c.len() > 1000, "{}", c.len());
        let a = assess(&t, &c, &sw("apache", "2.4.49"));
        let top = &a.matches[0];
        assert!(top.priority.exploited, "{top:?}");
        assert!(a.matches.iter().any(|m| m.cve == "CVE-2021-41773"));
        assert!(
            assess(&t, &c, &sw("nginx", "1.18.0"))
                .matches
                .iter()
                .any(|m| m.cve == "CVE-2021-23017")
        );
    }
}
