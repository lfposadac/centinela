# Verificación de propiedad

Centinela solo revisa objetivos cuya propiedad demostraste. Es lo que separa una herramienta de auditoría de una de ataque.

## Qué se verifica

El **origen** exacto: esquema, host y puerto (`https://tienda.example.com:443`). Verificar `example.com` no autoriza `api.example.com` ni al revés: cada host se verifica por separado.

## Cómo

Al agregar un objetivo, Centinela genera un reto de 32 bytes aleatorios (`centinela-verify=<64 caracteres hexadecimales>`). Lo publicas de una de dos formas:

| Método | Dónde | Cuándo usarlo |
| --- | --- | --- |
| DNS | Registro TXT en `_centinela-challenge.<host>` con el reto completo | Controlas el DNS |
| Archivo | `https://<host>/.well-known/centinela-verify.txt` con el reto como contenido | Controlas el servidor web |

Reglas al comprobarlo:

- El archivo se pide por HTTPS al mismo origen, **sin seguir redirecciones** (una redirección a otro sitio no prueba nada) y con un tamaño máximo de 1 KB.
- La comparación del reto es en tiempo constante.
- La verificación vence a los 30 días y se repite antes de cada revisión programada.
- Un reto no se reutiliza entre objetivos ni entre cuentas.

Es el mismo esquema que usan las autoridades de certificación (ACME, RFC 8555) y servicios como Google Search Console.
