# Hoja de ruta

## Fase 1: núcleo seguro

- [x] Documentación, modelo de amenazas y CI
- [x] Objetivos: normalización al origen y validación de direcciones (anti-SSRF)
- [x] Verificación de propiedad por DNS y `/.well-known`
- [x] Cliente HTTPS que conecta a la IP validada, con límites de tiempo, tamaño y redirecciones, `User-Agent` propio y límite de peticiones por host y por revisión
- [x] Revisión de cabeceras de un origen verificado, de punta a punta
- [x] Comparación entre dos revisiones: corregido, sigue abierto, nuevo
- [x] Revisión de cabeceras: HSTS, CSP, protección contra clickjacking, nosniff, Referrer-Policy, versiones visibles y atributos de cookies
- [x] TLS: certificado inválido (vencido, de otro dominio, sin autoridad reconocida), aviso antes de que venza y versión negociada
- [x] Archivos publicados por error (`.git`, `.env`, `.DS_Store`, `.svn`, `server-status`, `phpinfo`, respaldos), reconocidos por su contenido y sin copiar secretos
- [x] Catálogo KEV: lectura, búsqueda por CVE y prioridad (explotada, ransomware, severidad)
- [x] Software y versiones anunciados en las cabeceras
- [x] Tabla de versiones a CVE de la NVD (Apache, nginx, PHP, OpenSSL, lighttpd) y descarga diaria del catálogo KEV, versionadas en `data/`; en la consola, los CVE que aplicarían al software anunciado, primero los explotados

## Enlaces y mensajes sospechosos

- [x] Revisión de un enlace o del texto de un mensaje sin abrir el enlace: dominios parecidos a una marca (incluido el tuyo), letras de otros alfabetos, marca en un subdominio, `@`, IP, acortadores y frases de ingeniería social. En la consola: <https://lfposadac.github.io/centinela/#mensaje>
- [ ] Listas públicas de phishing (OpenPhish, Google Safe Browsing) y fecha de registro del dominio (RDAP), desde la API
- [ ] Pantallazos: extraer el texto y los enlaces con un modelo de visión, desde la API

## Fase 2: servicio y consola

- [ ] API con cuentas, objetivos, revisiones programadas y hallazgos (con el historial para la comparación entre revisiones)
- [x] Consola pública de revisión de cabeceras (reglas del núcleo en WebAssembly, sin red): <https://lfposadac.github.io/centinela/>
- [ ] Consola completa: objetivos, verificación, revisiones e historial

## Fase 3: chatbots

- [ ] Trabajador con garak para endpoints REST de chatbots verificados
- [ ] Hallazgos normalizados con la sonda y la versión de garak que los produjo
- [ ] La salida de garak y del chatbot se trata como datos no confiables: se valida contra un esquema y se recorta antes de guardarla o mostrarla
