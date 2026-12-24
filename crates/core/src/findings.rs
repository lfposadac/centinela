//! Hallazgos: qué se encontró, qué tan grave es y cómo se arregla.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Identificador estable de la revisión, p. ej. `headers.hsts.missing`.
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    /// Lo que se vio. Nunca incluye valores secretos.
    pub evidence: String,
    pub fix: &'static str,
}
