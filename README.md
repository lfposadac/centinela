# Centinela

Revisiones de seguridad para **tu propio** sitio web o chatbot, al día con las vulnerabilidades que se están explotando cada día.

> **Proyecto de portafolio.** Centinela solo revisa lo que demuestres que es tuyo (un registro DNS o un archivo en `/.well-known`). No es una herramienta para atacar sistemas ajenos: en Colombia el acceso abusivo a un sistema informático es delito (Ley 1273 de 2009, art. 269A), y en casi todos los países pasa lo mismo.

**In English:** Centinela runs security checks against websites and chatbots you prove you own (DNS TXT record or a `/.well-known` file). Web checks look at TLS, security headers, exposed files and software versions, and match what they find against CISA's Known Exploited Vulnerabilities catalog; chatbot checks run NVIDIA garak probes for prompt injection, jailbreaks and data leakage.

## Qué revisa

| Objetivo | Qué mira | Con qué |
| --- | --- | --- |
| Sitio web | Cabeceras de seguridad, TLS, archivos que no deberían estar publicados (`.git`, `.env`, respaldos), versiones de software visibles | Motor propio en Rust |
| Vulnerabilidades explotadas | Si lo que se detectó aparece en el catálogo KEV de CISA, que se actualiza a diario | Catálogo KEV (JSON público) |
| Chatbot | Inyección de prompts, jailbreaks, fuga de datos, codificaciones para evadir filtros | [garak](https://github.com/NVIDIA/garak) de NVIDIA |

## Estado

Fase 1 en curso: verificación de propiedad del objetivo y protección contra SSRF en el núcleo. El plan está en [docs/roadmap.md](docs/roadmap.md).

## Documentación

| Documento | Contenido |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Piezas, flujo de una revisión y límites |
| [docs/ownership.md](docs/ownership.md) | Cómo se demuestra que un objetivo es tuyo |
| [docs/threat-model.md](docs/threat-model.md) | Cómo se evita que Centinela se use como arma |
| [docs/roadmap.md](docs/roadmap.md) | Fases |
| [docs/development.md](docs/development.md) | Cómo correrlo y probarlo |
| [docs/adr/](docs/adr/) | Decisiones de arquitectura |

## Contacto

Luis Fernando Posada Cano · luisposadacano12@gmail.com · [LinkedIn](https://www.linkedin.com/in/luis-fernando-posada-cano-202657168)

Las vulnerabilidades de Centinela mismo se reportan según [SECURITY.md](SECURITY.md).
