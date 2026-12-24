# ADR 0003: priorizar con el catálogo KEV

**Estado:** aceptada

## Contexto

Un escáner que entrega cien hallazgos ordenados por CVSS deja a la pyme sin saber por dónde empezar. Lo urgente es lo que los atacantes ya están usando.

## Decisión

Los hallazgos con CVE se cruzan con el catálogo de vulnerabilidades explotadas conocidas (KEV) de CISA, que se publica como JSON público en <https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json>. Centinela lo descarga a diario, guarda su versión, y ordena primero lo que está en KEV (y, dentro de eso, lo usado en ransomware), después por severidad.

## Consecuencias

- Cada hallazgo guarda la versión del catálogo con la que se priorizó.
- Si CISA agrega una vulnerabilidad que ya estaba detectada, la siguiente revisión la sube de prioridad sin cambiar el código.
