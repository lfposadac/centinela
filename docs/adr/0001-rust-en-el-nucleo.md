# ADR 0001: Rust en el núcleo

**Estado:** aceptada

## Contexto

El núcleo de Centinela se conecta a servidores que no controlamos y procesa lo que responden: cabeceras, certificados, HTML, archivos. Es la parte más expuesta del sistema.

## Decisión

El núcleo y la API se escriben en Rust, con `unsafe` prohibido y sin `unwrap` fuera de las pruebas. El acceso a la red y al DNS va detrás de traits (`Resolver`, `Fetcher`) para probar las reglas sin salir a internet.

## Consecuencias

- Los errores de memoria y los pánicos por datos inesperados quedan fuera por construcción.
- La integración con garak (Python) va por una cola, no por FFI ([ADR 0002](0002-garak-en-un-trabajador.md)).
