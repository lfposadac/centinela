//! Núcleo de Centinela.
//!
//! - [`target`]: normaliza un objetivo a su origen y valida las direcciones a
//!   las que se puede conectar (anti-SSRF).
//! - [`ownership`]: retos y comprobación de propiedad por DNS o `/.well-known`.

pub mod ownership;
pub mod target;
