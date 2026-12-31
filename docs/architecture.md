# Arquitectura

```
consola web (React) ──► API (Rust, axum) ──► PostgreSQL
                              │
                              ├─► centinela-core (Rust): objetivos, verificación de propiedad,
                              │    conexiones seguras, revisiones web, cruce con KEV
                              │
                              └─► trabajador de chatbots (Python + garak) por una cola
```

## Piezas

| Pieza | Responsabilidad | Fase |
| --- | --- | --- |
| `crates/core` | Revisar enlaces y mensajes sospechosos sin abrirlos (`phishing.rs`). Normalizar objetivos, verificar propiedad (DNS y `/.well-known`), resolver y validar direcciones (anti-SSRF), revisiones web, cruce con el catálogo KEV | 1 |
| `crates/api` | Cuentas, objetivos, revisiones y hallazgos; programa revisiones y reverifica la propiedad | 2 |
| `llm/` | Corre garak contra el endpoint del chatbot verificado y devuelve los hallazgos normalizados | 3 |
| `crates/wasm` | Las reglas del núcleo compiladas a WebAssembly (sin la función `net`, así que no puede abrir conexiones) | 1 |
| `web/` | Consola. Hoy: revisión de cabeceras pegadas, en el navegador. Después: agregar un objetivo, verificarlo, lanzar revisiones y leer hallazgos con su arreglo | 1-2 |

## Flujo de una revisión

1. Agregas un objetivo (`https://tienda.example.com` o el endpoint de tu chatbot). Centinela lo normaliza al **origen** (esquema, host y puerto) y genera un reto aleatorio.
2. Publicas el reto en un registro TXT `_centinela-challenge.<host>` o en `https://<host>/.well-known/centinela-verify.txt`.
3. Centinela lo comprueba. La verificación vale 30 días y se repite antes de cada revisión programada; si el reto desaparece, las revisiones se detienen.
4. Antes de la revisión se resuelve el host, se descartan direcciones internas y se fija la IP (`target::pin`). Todas las peticiones van a esa IP con el cliente propio del núcleo ([ADR 0004](adr/0004-cliente-https-propio.md)), con el `User-Agent` de Centinela y un límite por host y por revisión. Las redirecciones se siguen solo dentro del mismo origen verificado.
5. Los hallazgos se cruzan con el catálogo KEV de CISA (vulnerabilidades explotadas activamente) para priorizar: primero lo que se está explotando hoy. El software y la versión que anuncia el servidor se cruzan con la tabla de CVE de la NVD (`vulns.rs`).

### Datos de vulnerabilidades

`scripts/update-data.py` descarga cada día (`.github/workflows/data.yml`) el catálogo KEV tal como lo publica CISA y, de la API CVE 2.0 de la NVD, los CVE de Apache HTTP Server, nginx, PHP, OpenSSL y lighttpd con sus rangos de versiones afectadas. Los guarda en `data/` solo si cambiaron, después de que las pruebas del núcleo validan los archivos; la historia de git es la de sus versiones. Cada resultado guarda la versión del catálogo KEV y la fecha de la tabla que usó.

Límites que la consola dice en cada resultado:

- Es una sospecha por la versión anunciada: Debian, Ubuntu y RHEL aplican parches sin cambiar el número. Si la versión trae la marca de la distribución (`7.4.3-4ubuntu2`), se avisa.
- Si la NVD limita la falla a un sistema operativo (p. ej. PHP-CGI en Windows), se muestra «solo en».
- No se usan los CVE que la NVD registra para «todas las versiones» ni las versiones previas (alpha, rc).

## Por qué así

- **Rust en el núcleo:** el código que habla con objetivos que no controlamos es el más expuesto; el tipado y la ausencia de `unsafe` ayudan a que un servidor hostil no tumbe al escáner.
- **garak aparte, en Python:** es la herramienta de referencia para chatbots y vive en Python; se aísla en un trabajador con su propia cola y sus propios límites ([ADR 0002](adr/0002-garak-en-un-trabajador.md)).
- **Cliente HTTPS propio:** el núcleo no puede conectarse a un nombre, solo a la IP que ya validó ([ADR 0004](adr/0004-cliente-https-propio.md)).
- **KEV antes que CVSS:** una vulnerabilidad crítica que nadie explota importa menos que una media que se explota hoy ([ADR 0003](adr/0003-priorizar-con-kev.md)).
