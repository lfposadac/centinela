//! Las reglas de Centinela en el navegador.
//!
//! La consola pública no se conecta a ningún sitio (AGENTS.md, regla 1): quien
//! la usa pega las cabeceras de una respuesta y aquí se revisan con el mismo
//! código del núcleo. Entra texto y sale JSON.

use serde::Serialize;
use wasm_bindgen::prelude::wasm_bindgen;

use centinela_core::findings::{Finding, Severity};
use centinela_core::kev::Catalog;
use centinela_core::phishing::{self, Brand, LinkReport, Risk};
use centinela_core::vulns::{self, Table};
use centinela_core::{headers, software};

/// Tope de lo que se acepta pegar: una respuesta real cabe de sobra.
pub const MAX_INPUT: usize = 64 * 1024;

#[derive(Serialize)]
struct Header {
    name: String,
    value: String,
}

#[derive(Serialize)]
struct Item {
    id: &'static str,
    severity: &'static str,
    title: String,
    evidence: String,
    observed: Vec<Header>,
    fix: &'static str,
}

#[derive(Serialize)]
struct Product {
    product: String,
    version: String,
}

#[derive(Serialize)]
struct Report {
    headers: usize,
    findings: Vec<Item>,
    software: Vec<Product>,
    truncated: bool,
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn item(f: Finding) -> Item {
    Item {
        id: f.id,
        severity: severity(f.severity),
        title: f.title,
        evidence: f.evidence,
        observed: f
            .observed
            .into_iter()
            .map(|o| Header {
                name: o.name,
                value: o.value,
            })
            .collect(),
        fix: f.fix,
    }
}

/// Lee «Nombre: valor» por línea; ignora la línea de estado y lo que no sea una
/// cabecera.
fn parse(raw: &str) -> Vec<(&str, &str)> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("HTTP/"))
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .filter(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_graphic()))
        .collect()
}

/// Revisa las cabeceras pegadas y devuelve el informe en JSON.
pub fn report(raw: &str) -> String {
    let truncated = raw.len() > MAX_INPUT;
    let mut end = raw.len().min(MAX_INPUT);
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    let pairs = parse(&raw[..end]);
    let mut found = headers::check(&headers::Headers(pairs.clone()));
    found.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let software = pairs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("server") || k.eq_ignore_ascii_case("x-powered-by"))
        .flat_map(|(_, v)| software::parse(v))
        .map(|s| Product {
            product: s.product,
            version: s.version,
        })
        .collect();
    let report = Report {
        headers: pairs.len(),
        findings: found.into_iter().map(item).collect(),
        software,
        truncated,
    };
    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_owned())
}

#[wasm_bindgen]
pub fn check(raw: &str) -> String {
    report(raw)
}

#[derive(Serialize)]
struct SignalOut {
    id: &'static str,
    severity: &'static str,
    title: &'static str,
    evidence: String,
}

#[derive(Serialize)]
struct LinkOut {
    input: String,
    host: String,
    host_unicode: String,
    registrable: String,
    risk: &'static str,
    signals: Vec<SignalOut>,
}

#[derive(Serialize)]
struct MessageOut {
    risk: &'static str,
    signals: Vec<SignalOut>,
    links: Vec<LinkOut>,
    brands_version: &'static str,
    truncated: bool,
}

fn risk_name(r: Risk) -> &'static str {
    match r {
        Risk::High => "high",
        Risk::Medium => "medium",
        Risk::Low => "low",
    }
}

fn signals_out(signals: Vec<phishing::Signal>) -> Vec<SignalOut> {
    signals
        .into_iter()
        .map(|s| SignalOut {
            id: s.id,
            severity: severity(s.severity),
            title: s.title,
            evidence: s.evidence,
        })
        .collect()
}

fn link_out(l: LinkReport) -> LinkOut {
    LinkOut {
        input: l.input,
        host: l.host,
        host_unicode: l.host_unicode,
        registrable: l.registrable,
        risk: risk_name(l.risk),
        signals: signals_out(l.signals),
    }
}

/// Revisa un enlace o el texto de un mensaje. `own_domains`: dominios propios
/// separados por comas, para detectar también los que se parecen a ellos.
pub fn message_report(text: &str, own_domains: &str) -> String {
    let truncated = text.len() > MAX_INPUT;
    let mut end = text.len().min(MAX_INPUT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let own: Vec<Brand> = own_domains
        .split(',')
        .map(|d| d.trim().trim_start_matches("www.").to_ascii_lowercase())
        .filter(|d| d.contains('.') && d.len() <= 253)
        .take(5)
        .map(|d| Brand {
            name: d.clone(),
            domains: vec![d],
        })
        .collect();
    let r = phishing::check_message(&text[..end], &own);
    let out = MessageOut {
        risk: risk_name(r.risk),
        signals: signals_out(r.signals),
        links: r.links.into_iter().map(link_out).collect(),
        brands_version: r.brands_version,
        truncated,
    };
    serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_owned())
}

#[wasm_bindgen]
pub fn check_message(text: &str, own_domains: &str) -> String {
    message_report(text, own_domains)
}

#[derive(Serialize)]
struct VulnOut {
    cve: String,
    cvss: Option<f32>,
    exploited: bool,
    ransomware: bool,
    kev_name: Option<String>,
    only_on: Vec<String>,
}

#[derive(Serialize)]
struct AssessmentOut {
    product: String,
    version: String,
    distro_build: bool,
    vulnerabilities: Vec<VulnOut>,
    table_generated: String,
    kev_version: String,
}

/// Cruza el software anunciado (`[{"product","version"}]`, como lo devuelve
/// [`check`]) con la tabla de CVE de la NVD y el catálogo KEV. Las dos fuentes
/// las sirve la propia consola; aquí no hay red.
pub fn vulnerabilities_report(table: &str, kev: &str, software_json: &str) -> String {
    #[derive(serde::Deserialize)]
    struct In {
        product: String,
        version: String,
    }
    let (Ok(table), Ok(catalog), Ok(items)) = (
        Table::parse(table.as_bytes()),
        Catalog::parse(kev.as_bytes()),
        serde_json::from_str::<Vec<In>>(software_json),
    ) else {
        return r#"{"error":"datos inválidos"}"#.to_owned();
    };
    let out: Vec<AssessmentOut> = items
        .into_iter()
        .take(10)
        .map(|i| {
            let a = vulns::assess(
                &table,
                &catalog,
                &software::Software {
                    product: i.product,
                    version: i.version,
                },
            );
            AssessmentOut {
                product: a.product,
                version: a.version,
                distro_build: a.distro_build,
                vulnerabilities: a
                    .matches
                    .into_iter()
                    .map(|m| VulnOut {
                        cve: m.cve,
                        cvss: m.cvss,
                        exploited: m.priority.exploited,
                        ransomware: m.priority.ransomware,
                        kev_name: m.kev_name,
                        only_on: m.only_on,
                    })
                    .collect(),
                table_generated: a.table_generated,
                kev_version: a.kev_version,
            }
        })
        .collect();
    serde_json::to_string(&out).unwrap_or_else(|_| "[]".to_owned())
}

#[wasm_bindgen]
pub fn vulnerabilities(table: &str, kev: &str, software_json: &str) -> String {
    vulnerabilities_report(table, kev, software_json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(raw: &str) -> serde_json::Value {
        serde_json::from_str(&report(raw)).unwrap_or_default()
    }

    #[test]
    fn reports_findings_with_evidence_and_software() {
        let r = json(
            "HTTP/2 200\nServer: Apache/2.4.49\nSet-Cookie: sid=s3cr3t; Path=/\nStrict-Transport-Security: max-age=60\n",
        );
        assert_eq!(r["headers"], 3);
        let findings = r["findings"].as_array().cloned().unwrap_or_default();
        assert!(findings.iter().any(|f| f["id"] == "headers.hsts.short"));
        assert_eq!(r["software"][0]["product"], "apache");
        assert_eq!(r["software"][0]["version"], "2.4.49");
        // Los más graves primero.
        assert_eq!(findings[0]["severity"], "medium");
    }

    #[test]
    fn never_echoes_cookie_values() {
        let out = report("Set-Cookie: sid=s3cr3t-de-sesion; Path=/\n");
        assert!(!out.contains("s3cr3t-de-sesion"));
        assert!(out.contains("sid=[oculto]"));
    }

    #[test]
    fn checks_messages_and_own_domains() {
        let r: serde_json::Value = serde_json::from_str(&message_report(
            "Pague hoy mismo en induretr0s.com/pago",
            "induretros.com",
        ))
        .unwrap_or_default();
        assert_eq!(r["risk"], "high");
        assert_eq!(r["links"][0]["signals"][0]["id"], "link.lookalike");
        assert!(r["brands_version"].as_str().is_some_and(|v| !v.is_empty()));
    }

    #[test]
    fn caps_the_input_and_ignores_garbage() {
        let big = format!("Server: nginx\n{}", "x".repeat(MAX_INPUT * 2));
        let r = json(&big);
        assert_eq!(r["truncated"], true);
        assert_eq!(r["headers"], 1);
        let r = json("esto no son cabeceras\n: sin nombre\nmal nombre: x\n");
        assert_eq!(r["headers"], 0);
    }

    #[test]
    fn crosses_announced_software_with_the_published_data() {
        let table = include_str!("../../../data/cve/web-software.json");
        let kev = include_str!("../../../data/kev/known_exploited_vulnerabilities.json");
        let r: serde_json::Value = serde_json::from_str(&vulnerabilities_report(
            table,
            kev,
            r#"[{"product":"apache","version":"2.4.49"}]"#,
        ))
        .unwrap();
        let first = &r[0]["vulnerabilities"][0];
        assert_eq!(first["exploited"], true);
        assert!(r[0]["kev_version"].as_str().unwrap().starts_with("20"));
        assert!(vulnerabilities_report("{", kev, "[]").contains("error"));
    }
}
