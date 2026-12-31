# Centinela

Revisiones de seguridad para **tu propio** sitio web o chatbot, al día con las vulnerabilidades que se están explotando cada día.

> **Proyecto de portafolio.** Centinela solo revisa lo que demuestres que es tuyo (un registro DNS o un archivo en `/.well-known`). No es una herramienta para atacar sistemas ajenos: en Colombia el acceso abusivo a un sistema informático es delito (Ley 1273 de 2009, art. 269A), y en casi todos los países pasa lo mismo.

**In English:** Centinela runs security checks against websites and chatbots you prove you own (DNS TXT record or a `/.well-known` file). Today the Rust core verifies ownership, blocks SSRF, talks HTTPS only to the address it validated (rate limited, with its own User-Agent), checks security headers and announced software versions, flags phishing links and social-engineering messages without opening them, compares two scans, and ranks CVEs with CISA's Known Exploited Vulnerabilities catalog. TLS checks, exposed files and chatbot probes with NVIDIA garak come next.

## Qué revisa

| Objetivo | Qué mira | Estado |
| --- | --- | --- |
| Sitio web | Cabeceras de seguridad (HSTS, CSP, clickjacking, nosniff, Referrer-Policy, cookies) y versiones de software visibles | Hecho |
| Vulnerabilidades del software anunciado | Los CVE de la NVD que aplicarían a la versión que muestra el servidor, primero los del catálogo KEV de CISA (explotados hoy); las dos fuentes se descargan a diario | Hecho |
| Enlace o mensaje que te llegó | Dominios que imitan a una marca o al tuyo, letras de otros alfabetos, enlaces que esconden el destino y frases de ingeniería social (prisa, amenazas, pedir claves o cambiar la cuenta de pago). No abre el enlace | Hecho; pantallazos y listas de phishing, pendientes |
| Sitio web | TLS (certificado, vencimiento, versión) y archivos que no deberían estar publicados (`.git`, `.env`, respaldos) | Hecho en el núcleo; falta la API que lo programe |
| Chatbot | Inyección de prompts, jailbreaks, fuga de datos, con [garak](https://github.com/NVIDIA/garak) de NVIDIA | Pendiente |

También está hecho lo que va antes de cualquier revisión: la verificación de propiedad (DNS o `/.well-known`) y la validación de direcciones contra SSRF. El núcleo ya tiene su propio cliente HTTPS: conecta a la IP que validó sin volver a resolver el nombre, no sigue redirecciones a otro origen, se identifica con `User-Agent: Centinela/<versión>` y no pasa de 2 peticiones por segundo a un mismo host ni de 50 por revisión. La revisión de cabeceras de un origen verificado funciona de punta a punta, y dos revisiones se pueden comparar para ver qué se corrigió, qué sigue abierto y qué apareció. Faltan la API que las programe y guarde, y la consola. El plan está en [docs/roadmap.md](docs/roadmap.md).

## Pruébalo

En el navegador: <https://lfposadac.github.io/centinela/>. Pegas las cabeceras de una respuesta y la consola las revisa con las reglas del núcleo compiladas a WebAssembly. En la pestaña *Enlace o mensaje* pegas un enlace o un mensaje sospechoso y te muestra las señales de suplantación e ingeniería social, sin abrir el enlace. Ninguna de las dos se conecta a ningún sitio.

En la terminal, un ejemplo lee la respuesta de tu sitio por la entrada estándar. Tampoco se conecta a nada:

```bash
curl -sI https://tu-sitio.example | cargo run -p centinela-core --example headers
# o con la respuesta de ejemplo del repositorio:
cargo run -p centinela-core --example headers < docs/examples/cabeceras.txt
```

```text
7 hallazgos en 7 cabeceras

[MEDIA  ] Cookie sin atributos de seguridad  (headers.cookie.flags)
          visto: cookie `PHPSESSID` sin Secure, HttpOnly, SameSite
          > Set-Cookie: PHPSESSID=[oculto]; path=/
          arreglo: Marca las cookies de sesión con Secure, HttpOnly y SameSite=Lax (o Strict).

[BAJA   ] HSTS con vigencia corta o inválida  (headers.hsts.short)
          visto: max-age de 3600 segundos, menos de seis meses
          > Strict-Transport-Security: max-age=3600
          ...

Software anunciado:
  apache 2.4.49
  php 8.1.2
```

Cada hallazgo trae la cabecera exacta que lo respalda (las líneas con `>`), para que puedas comprobarlo tú mismo. Los valores de cookies y credenciales nunca se guardan: quedan como `[oculto]`.

## Documentación

| Documento | Contenido |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Piezas, flujo de una revisión y límites |
| [docs/ownership.md](docs/ownership.md) | Cómo se demuestra que un objetivo es tuyo |
| [docs/threat-model.md](docs/threat-model.md) | Cómo se evita que Centinela se use como arma |
| [docs/roadmap.md](docs/roadmap.md) | Fases |
| [docs/development.md](docs/development.md) | Cómo correrlo y probarlo |
| [docs/adr/](docs/adr/) | Decisiones de arquitectura |

## Licencia

[Apache-2.0](LICENSE). Puedes usarlo, cambiarlo y redistribuirlo, también con fines comerciales, conservando el aviso de [NOTICE](NOTICE) e indicando qué cambiaste.

## Contacto

Luis Fernando Posada Cano · luisposadacano12@gmail.com · [LinkedIn](https://www.linkedin.com/in/luis-fernando-posada-cano-202657168)

Las vulnerabilidades de Centinela mismo se reportan según [SECURITY.md](SECURITY.md).
