//! Catálogo de vulnerabilidades explotadas conocidas (KEV) de CISA
//! (docs/adr/0003-priorizar-con-kev.md).
//!
//! El catálogo se publica como JSON en
//! <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>
//! y se actualiza cuando CISA confirma explotación activa. No trae rangos de
//! versiones: dice qué CVE se están explotando. Por eso el cruce es por CVE.

use std::collections::HashMap;

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
#[error("el catálogo KEV no tiene el formato esperado: {0}")]
pub struct ParseError(#[from] serde_json::Error);

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    #[serde(rename = "cveID")]
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: String,
    #[serde(default)]
    pub due_date: String,
    #[serde(default)]
    pub required_action: String,
    /// "Known" si se usó en campañas de ransomware.
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
}

impl Entry {
    pub fn ransomware(&self) -> bool {
        self.known_ransomware_campaign_use.eq_ignore_ascii_case("known")
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    catalog_version: String,
    date_released: String,
    vulnerabilities: Vec<Entry>,
}

/// Catálogo indexado por CVE, con la versión que se guarda en cada hallazgo.
#[derive(Debug)]
pub struct Catalog {
    pub version: String,
    pub released: String,
    by_cve: HashMap<String, Entry>,
}

impl Catalog {
    pub fn parse(json: &[u8]) -> Result<Self, ParseError> {
        let raw: Raw = serde_json::from_slice(json)?;
        let by_cve = raw
            .vulnerabilities
            .into_iter()
            .map(|e| (e.cve_id.to_ascii_uppercase(), e))
            .collect();
        Ok(Self {
            version: raw.catalog_version,
            released: raw.date_released,
            by_cve,
        })
    }

    pub fn len(&self) -> usize {
        self.by_cve.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_cve.is_empty()
    }

    pub fn get(&self, cve: &str) -> Option<&Entry> {
        self.by_cve.get(&cve.trim().to_ascii_uppercase())
    }
}

/// Prioridad de una vulnerabilidad detectada: primero lo que se explota hoy,
/// y dentro de eso lo usado en ransomware; después la severidad (CVSS × 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Priority {
    pub exploited: bool,
    pub ransomware: bool,
    pub cvss_tenths: u8,
}

pub fn priority(catalog: &Catalog, cve: &str, cvss: f32) -> Priority {
    let entry = catalog.get(cve);
    Priority {
        exploited: entry.is_some(),
        ransomware: entry.is_some_and(Entry::ransomware),
        cvss_tenths: (cvss.clamp(0.0, 10.0) * 10.0).round() as u8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Extracto con la forma del catálogo real; los datos son de CVE públicos.
    const SAMPLE: &str = r#"{
      "title": "CISA Catalog of Known Exploited Vulnerabilities",
      "catalogVersion": "2026.12.23",
      "dateReleased": "2026-12-23T17:00:00.000Z",
      "count": 2,
      "vulnerabilities": [
        {"cveID": "CVE-2021-41773", "vendorProject": "Apache", "product": "HTTP Server",
         "vulnerabilityName": "Apache HTTP Server Path Traversal Vulnerability", "dateAdded": "2021-11-03",
         "shortDescription": "…", "requiredAction": "Apply updates per vendor instructions.", "dueDate": "2021-11-17",
         "knownRansomwareCampaignUse": "Known", "notes": "", "cwes": ["CWE-22"]},
        {"cveID": "CVE-2023-0001", "vendorProject": "Ejemplo", "product": "Producto",
         "vulnerabilityName": "Vulnerabilidad de ejemplo", "dateAdded": "2023-01-10",
         "knownRansomwareCampaignUse": "Unknown"}
      ]
    }"#;

    #[test]
    fn parses_and_looks_up_by_cve() {
        let c = Catalog::parse(SAMPLE.as_bytes()).unwrap();
        assert_eq!(c.version, "2026.12.23");
        assert_eq!(c.len(), 2);
        let e = c.get(" cve-2021-41773 ").unwrap();
        assert_eq!(e.product, "HTTP Server");
        assert!(e.ransomware());
        assert!(!c.get("CVE-2023-0001").unwrap().ransomware());
        assert!(c.get("CVE-1999-0001").is_none());
    }

    #[test]
    fn exploited_vulnerabilities_come_first() {
        let c = Catalog::parse(SAMPLE.as_bytes()).unwrap();
        let mut found = [
            ("CVE-2024-9999", priority(&c, "CVE-2024-9999", 9.8)), // crítica, no explotada
            ("CVE-2023-0001", priority(&c, "CVE-2023-0001", 5.3)), // media, explotada
            ("CVE-2021-41773", priority(&c, "CVE-2021-41773", 7.5)), // alta, explotada con ransomware
        ];
        found.sort_by_key(|f| std::cmp::Reverse(f.1));
        assert_eq!(found.map(|f| f.0), ["CVE-2021-41773", "CVE-2023-0001", "CVE-2024-9999"]);
    }

    #[test]
    fn rejects_a_catalog_with_another_shape() {
        assert!(Catalog::parse(b"{\"vulnerabilities\": 3}").is_err());
        assert!(Catalog::parse(b"<html>").is_err());
    }
}
