# Modelo de amenazas

El riesgo principal de un escáner no es que lo ataquen: es que **lo usen para atacar**. Los controles van primero contra eso.

| Amenaza | Ejemplo | Control |
| --- | --- | --- |
| Revisar un sitio ajeno | Agregar `banco.example` y lanzar una revisión | Verificación de propiedad del origen exacto por DNS o `/.well-known`, vigente 30 días ([ownership.md](ownership.md)) |
| Verificar con una redirección | El archivo de verificación redirige a otro dominio que sí controla el atacante | La verificación no sigue redirecciones |
| SSRF hacia la red interna | Un objetivo cuyo DNS apunta a `10.0.0.5`, `127.0.0.1` o `169.254.169.254` (metadatos de la nube) | Se resuelve el nombre, se rechazan direcciones privadas, loopback, link-local, CGNAT, multicast, reservadas y de documentación (IPv4 e IPv6, incluidas las IPv4 mapeadas en IPv6) y se conecta a la IP validada |
| DNS rebinding | El nombre resuelve a una IP pública al validar y a una interna al conectar | Se conecta a la IP ya validada, sin volver a resolver |
| Redirecciones hacia otro sitio | Una respuesta `302` hacia un dominio no verificado o una IP interna | Solo se siguen redirecciones dentro del mismo origen, y cada salto pasa otra vez por la validación de direcciones |
| Denegación de servicio con Centinela | Lanzar muchas revisiones seguidas | Límites por objetivo y por cuenta; revisiones de bajo impacto, sin fuerza bruta |
| Fuga de secretos encontrados | Una revisión encuentra un `.env` con claves | El hallazgo guarda la ruta y el tipo de secreto, nunca su valor |
| Fuga de sesiones por la evidencia | La evidencia de un hallazgo copia una cookie o una credencial de la respuesta | `Observed::new` tapa el valor de `Set-Cookie`, `Cookie`, `Authorization` y similares, y recorta valores largos; hay pruebas que lo verifican |
| Servidor hostil | Respuestas enormes o lentas para colgar al escáner | Tiempos máximos y tamaño máximo de respuesta en cada petición |
