# AGENTS.md

Guía para agentes de IA (Claude Code, Codex, Cursor…) que trabajan en Centinela.

## Qué es

Escáner de seguridad para sitios y chatbots propios, proyecto de portafolio. Núcleo en Rust (`crates/`), revisión de chatbots con garak en Python (`llm/`) y consola React (`web/`). Arquitectura en [docs/architecture.md](docs/architecture.md).

## Reglas que no se rompen

1. **Solo objetivos verificados:** ninguna revisión sale sin una verificación de propiedad vigente del dominio exacto ([docs/ownership.md](docs/ownership.md)). Ni en pruebas se apunta a dominios ajenos: se usan `example.com`, `*.test` y servidores locales de prueba.
2. **Sin SSRF:** toda conexión hacia un objetivo pasa por `centinela_core::target`, que resuelve el nombre y rechaza direcciones privadas, de loopback, link-local, de metadatos de nube y reservadas, y conecta a la IP que validó (no vuelve a resolver).
3. **Revisiones pasivas o de bajo impacto:** nada de fuerza bruta, explotación ni denegación de servicio. Límite de peticiones por objetivo y `User-Agent` que identifica a Centinela.
4. **Sin secretos en el código ni en los hallazgos:** si una revisión encuentra una credencial expuesta, el hallazgo guarda dónde está y su tipo, nunca el valor.
5. **Fuentes al día:** el catálogo KEV y las sondas de garak se versionan; cada hallazgo guarda la versión que usó.
6. **Pruebas:** toda regla nueva con pruebas, incluida una que intente el abuso (otro dominio, IP interna, redirección a una IP interna).
7. **Rust:** `unsafe` prohibido, sin `unwrap` fuera de pruebas, `cargo clippy -- -D warnings` y `cargo fmt`.
8. **Idiomas:** código e identificadores en inglés; documentación e interfaz en español (con inglés en la consola).
9. **PRs pequeños** con commits convencionales y sus pruebas.

## Al terminar

Reporta qué cambió, qué pruebas corriste y su resultado, y lo que no pudiste verificar.
