# Modelo de amenazas

El riesgo principal de un escáner no es que lo ataquen: es que **lo usen para atacar**. Los controles van primero contra eso.

| Amenaza | Ejemplo | Control |
| --- | --- | --- |
| Revisar un sitio ajeno | Agregar `banco.example` y lanzar una revisión | Verificación de propiedad del origen exacto por DNS o `/.well-known`, vigente 30 días ([ownership.md](ownership.md)) |
| Verificar con una redirección | El archivo de verificación redirige a otro dominio que sí controla el atacante | La verificación no sigue redirecciones |
| SSRF hacia la red interna | Un objetivo cuyo DNS apunta a `10.0.0.5`, `127.0.0.1` o `169.254.169.254` (metadatos de la nube) | Se resuelve el nombre, se rechazan direcciones privadas, loopback, link-local, CGNAT, multicast, reservadas y de documentación (IPv4 e IPv6, incluidas las IPv4 mapeadas en IPv6) y se conecta a la IP validada |
| DNS rebinding | El nombre resuelve a una IP pública al validar y a una interna al conectar | Se conecta a la IP ya validada, sin volver a resolver |
| Redirecciones hacia otro sitio | Una respuesta `302` hacia un dominio no verificado o una IP interna | `scan::scan_headers` sigue como máximo 3 redirecciones y solo dentro del mismo origen (esquema, host y puerto), siempre hacia la IP ya validada; cualquier otra detiene la revisión. Hay pruebas con otro dominio, `http`, `127.0.0.1`, `169.254.169.254` y `//10.0.0.1` |
| Denegación de servicio con Centinela | Lanzar muchas revisiones seguidas | `limits`: como máximo 2 peticiones por segundo a un mismo host (ráfaga de 3) y 50 peticiones por revisión. Solo `GET`, sin fuerza bruta. Falta el límite por cuenta, que llega con la API |
| Fuga de secretos encontrados | Una revisión encuentra un `.env` con claves | El hallazgo guarda la ruta y el tipo de secreto, nunca su valor |
| Escaneo anónimo | El dueño ve tráfico en sus registros y no sabe de dónde viene | Cada petición lleva `User-Agent: Centinela/<versión> (+https://github.com/lfposadac/centinela)` |
| Revisar sin verificación vigente | Una revisión que llega con la verificación de otro origen, de un dominio padre o vencida | `scan_headers` compara el origen exacto y la vigencia antes de enviar nada; las pruebas comprueban que no sale ninguna petición |
| Inyección en la petición | Una ruta con `\r\n` que agrega cabeceras, o `//otro-host` | El cliente solo acepta rutas ASCII visibles que empiezan por una sola `/` |
| Intermediario o certificado ajeno | La IP validada presenta un certificado de otro dominio | TLS con rustls y las autoridades de Mozilla (`webpki-roots`); el nombre del certificado debe coincidir con el origen. Una prueba levanta un servidor TLS local con un certificado de otro nombre y comprueba que se rechaza |
| Falsos positivos de archivos expuestos | Un sitio responde 200 con su página de inicio a cualquier ruta y parece tener `.env` | Cada archivo se reconoce por su contenido (firma de ZIP, `ref: refs/`, variables `NOMBRE=`), no por el código de estado. Una prueba lo cubre |
| Secretos en el hallazgo de un `.env` | El hallazgo copia las claves que encontró | Se guarda cuántas variables hay y cuántas tienen nombre de credencial, nunca sus valores |
| Abrir el enlace sospechoso que se revisa | Revisar un enlace de phishing lo visita, le avisa al atacante que alguien lo abrió o descarga algo malicioso | `phishing.rs` solo analiza el texto: nunca resuelve ni abre el enlace. En la consola corre en el navegador, sin red |
| Falsa tranquilidad | Un enlace sin señales se toma como seguro | El resultado más bajo dice «sin señales fuertes», nunca «seguro», y recomienda entrar escribiendo la dirección oficial |
| Fuga de sesiones por la evidencia | La evidencia de un hallazgo copia una cookie o una credencial de la respuesta | `Observed::new` tapa el valor de `Set-Cookie`, `Cookie`, `Authorization` y similares, y recorta valores largos; hay pruebas que lo verifican |
| Servidor hostil | Respuestas enormes o lentas para colgar al escáner | `http::Client`: 5 s para conectar, 10 s por lectura, 20 s por petición, 32 KiB de cabeceras y un tope de cuerpo por revisión (512 KiB por defecto) |
