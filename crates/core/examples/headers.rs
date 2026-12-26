//! Revisa las cabeceras de una respuesta que ya tienes, sin conectarse a nada.
//!
//! ```bash
//! curl -sI https://tu-sitio.example | cargo run -p centinela-core --example headers
//! cargo run -p centinela-core --example headers < docs/examples/cabeceras.txt
//! ```

use std::io::{self, Read, Write};

use centinela_core::findings::Severity;
use centinela_core::{headers, software};

fn label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRÍTICA",
        Severity::High => "ALTA",
        Severity::Medium => "MEDIA",
        Severity::Low => "BAJA",
        Severity::Info => "INFO",
    }
}

fn main() -> io::Result<()> {
    let mut raw = String::new();
    io::stdin().read_to_string(&mut raw)?;

    // La primera línea es la de estado (HTTP/1.1 200 OK); el resto, «Nombre: valor».
    let pairs: Vec<(&str, &str)> = raw
        .lines()
        .skip_while(|l| l.starts_with("HTTP/"))
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim(), v.trim()))
        .collect();

    let mut found = headers::check(&headers::Headers(pairs.clone()));
    found.sort_by_key(|f| std::cmp::Reverse(f.severity));

    let mut out = io::stdout().lock();
    writeln!(out, "{} hallazgos en {} cabeceras\n", found.len(), pairs.len())?;
    for f in &found {
        writeln!(out, "[{:<7}] {}  ({})", label(f.severity), f.title, f.id)?;
        writeln!(out, "          visto: {}", f.evidence)?;
        for o in &f.observed {
            writeln!(out, "          > {}: {}", o.name, o.value)?;
        }
        writeln!(out, "          arreglo: {}\n", f.fix)?;
    }

    let announced: Vec<_> = pairs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("server") || k.eq_ignore_ascii_case("x-powered-by"))
        .flat_map(|(_, v)| software::parse(v))
        .collect();
    if !announced.is_empty() {
        writeln!(out, "Software anunciado:")?;
        for s in announced {
            writeln!(out, "  {} {}", s.product, s.version)?;
        }
    }
    Ok(())
}
