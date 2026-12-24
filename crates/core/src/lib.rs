//! Núcleo de Centinela.
//!
//! - [`target`]: normaliza un objetivo a su origen y valida las direcciones a
//!   las que se puede conectar (anti-SSRF).
//! - [`ownership`]: retos y comprobación de propiedad por DNS o `/.well-known`.
//! - [`headers`]: cabeceras de seguridad de una respuesta.
//! - [`software`]: productos y versiones que anuncia el servidor.
//! - [`kev`]: catálogo KEV de CISA y prioridad de lo detectado.

pub mod findings;
pub mod headers;
pub mod kev;
pub mod ownership;
pub mod software;
pub mod target;
