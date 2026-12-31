//! Núcleo de Centinela.
//!
//! - [`target`]: normaliza un objetivo a su origen y valida las direcciones a
//!   las que se puede conectar (anti-SSRF).
//! - [`ownership`]: retos y comprobación de propiedad por DNS o `/.well-known`.
//! - [`headers`]: cabeceras de seguridad de una respuesta.
//! - [`software`]: productos y versiones que anuncia el servidor.
//! - [`kev`]: catálogo KEV de CISA y prioridad de lo detectado.
//! - [`version`]: comparación de versiones (`1.1.1k`, `2.4.49`).
//! - [`vulns`]: CVE que aplicarían a la versión anunciada, priorizados con KEV.
//! - [`limits`]: límite de peticiones por host y presupuesto por revisión.
//! - [`http`]: cliente HTTPS que conecta a la IP validada.
//! - [`scan`]: revisión de cabeceras de un origen verificado.
//! - [`phishing`]: enlaces y mensajes sospechosos, sin abrir el enlace.
//! - [`compare`]: qué se corrigió, qué sigue y qué apareció entre dos revisiones.

pub mod compare;
#[cfg(feature = "net")]
pub mod exposed;
pub mod findings;
pub mod headers;
#[cfg(feature = "net")]
pub mod http;
pub mod kev;
pub mod limits;
pub mod ownership;
pub mod phishing;
#[cfg(feature = "net")]
pub mod scan;
pub mod software;
pub mod target;
#[cfg(feature = "net")]
pub mod tls;
pub mod version;
pub mod vulns;
