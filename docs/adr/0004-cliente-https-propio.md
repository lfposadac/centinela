# ADR 0004: cliente HTTPS propio sobre rustls

**Estado:** aceptada

## Contexto

Centinela solo puede conectarse a la IP que validó contra SSRF, sin volver a resolver el nombre (DNS rebinding). También tiene que limitar tiempos y tamaños, no seguir redirecciones por su cuenta, no usar proxies del sistema e identificarse con su `User-Agent`.

Un cliente general como reqwest permite casi todo eso con configuración, pero cada opción es un lugar donde un cambio de versión o un descuido puede reactivar la resolución de nombres, un proxy o las redirecciones. Lo que el núcleo necesita es poco: un `GET` HTTP/1.1 sobre TLS.

## Decisión

`crates/core/src/http.rs` abre el socket hacia la IP de un `target::Pinned` (que solo se obtiene después de validar la dirección), hace TLS con rustls usando el nombre del origen para SNI y para el certificado, y lee la respuesta con httparse. Las autoridades de certificación son las de Mozilla (`webpki-roots`), no las del sistema. Cada petición pasa por el límite por host y gasta del presupuesto de la revisión.

## Consecuencias

- El cliente no tiene forma de conectar a un nombre: el riesgo de rebinding queda cerrado por el tipo, no por una opción.
- Solo habla HTTP/1.1 y no descomprime respuestas (pide `Accept-Encoding: identity`). Para revisar cabeceras y archivos pequeños alcanza.
- Las pruebas levantan servidores TLS locales con certificados generados en la prueba (rcgen), sin tocar dominios ajenos.
