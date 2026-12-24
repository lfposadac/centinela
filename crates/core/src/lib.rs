//! Núcleo de Centinela.
//!
//! - [`target`]: normaliza un objetivo a su origen y valida las direcciones a
//!   las que se puede conectar (anti-SSRF).
//! - [`ownership`]: retos y comprobación de propiedad por DNS o `/.well-known`.
//! - [`headers`]: cabeceras de seguridad de una respuesta.

pub mod findings;
pub mod headers;
pub mod ownership;
pub mod target;
