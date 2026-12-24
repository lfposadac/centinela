# ADR 0002: garak en un trabajador aparte

**Estado:** aceptada

## Contexto

[garak](https://github.com/NVIDIA/garak) es el escáner de vulnerabilidades de LLM de NVIDIA: prueba inyección de prompts, jailbreaks, fuga de datos y otras fallas. Es una herramienta de línea de comandos en Python que habla con endpoints REST mediante su generador `rest` (`--target_type rest`) y una configuración del endpoint.

## Decisión

Las revisiones de chatbots las corre un trabajador en Python que toma trabajos de una cola, arma la configuración del generador REST para el endpoint **ya verificado**, ejecuta garak con un conjunto acotado de sondas y devuelve hallazgos normalizados (sonda, detector, tasa de fallas, versión de garak).

## Consecuencias

- El núcleo en Rust no depende de Python ni de sus dependencias.
- El trabajador corre sin acceso a la red interna y con límite de peticiones por objetivo: garak envía muchos prompts y el chatbot puede tener costo por uso.
