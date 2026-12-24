# Hoja de ruta

## Fase 1: núcleo seguro

- [x] Documentación, modelo de amenazas y CI
- [x] Objetivos: normalización al origen y validación de direcciones (anti-SSRF)
- [x] Verificación de propiedad por DNS y `/.well-known`
- [ ] Cliente HTTP que conecta a la IP validada, con límites de tiempo, tamaño y redirecciones
- [x] Revisión de cabeceras: HSTS, CSP, protección contra clickjacking, nosniff, Referrer-Policy, versiones visibles y atributos de cookies
- [ ] Revisiones web: TLS, archivos expuestos
- [x] Catálogo KEV: lectura, búsqueda por CVE y prioridad (explotada, ransomware, severidad)
- [x] Software y versiones anunciados en las cabeceras
- [ ] Tabla de versiones a CVE (de OSV o NVD) y descarga diaria del catálogo KEV

## Fase 2: servicio y consola

- [ ] API con cuentas, objetivos, revisiones programadas y hallazgos
- [ ] Consola web

## Fase 3: chatbots

- [ ] Trabajador con garak para endpoints REST de chatbots verificados
- [ ] Hallazgos normalizados con la sonda y la versión de garak que los produjo
