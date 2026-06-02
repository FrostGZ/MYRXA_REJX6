# MYRXA-REJX6 - Bot Discord con doble cifrado

Este proyecto implementa **MYRXA-REJX6**, un algoritmo híbrido de cifrado en cascada aplicado a una operación telemática mediante Discord.

La aplicación usa un bot de Discord que actúa como **Persona 2 simulada**, mientras que el usuario real actúa como **Persona 1**.

## Funcionamiento general

```text
Persona 1 escribe un mensaje
↓
MYRXA-REJX6 genera claves con ECC/ECDH + HKDF-SHA256
↓
El mensaje se cifra con IDEA-TCTR
↓
El resultado se vuelve a cifrar con AES-CTR
↓
Se genera HMAC-SHA256
↓
Se firma digitalmente con ECDSA
↓
Discord transporta el paquete cifrado
↓
El bot actúa como Persona 2 y descifra el mensaje
```

## Cifrado en cascada

MYRXA-REJX6 utiliza doble cifrado:

```text
Mensaje original
↓
IDEA-TCTR
↓
AES-CTR
↓
Texto cifrado final
```

Después del cifrado, el paquete se protege con:

```text
HMAC-SHA256 → integridad del paquete
ECDSA → firma digital del emisor
```

## Componentes criptográficos

```text
ECC/ECDH: genera el secreto compartido entre Persona 1 y Persona 2.
HKDF-SHA256: deriva claves separadas desde el secreto compartido.
IDEA-TCTR: primera capa de cifrado.
AES-CTR: segunda capa de cifrado.
HMAC-SHA256: verifica que el paquete no haya sido alterado.
ECDSA: firma digital para autenticar al emisor.
Discord Bot: simula la Persona 2 en una operación telemática real.
```

## Archivos incluidos

```text
myrxa\_rejx6.py
discord\_bot\_persona2.py
requirements.txt
.env
COMANDOS\_BOT\_PERSONA2.txt
setup\_bot\_persona2\_windows.bat
start\_bot\_persona2\_windows.bat
```

> Importante: el archivo `.env` no debe compartirse porque contiene el token privado del bot.

# 1\. Crear el bot en Discord

Para ejecutar el proyecto, primero se debe crear un bot en Discord Developer Portal.

## Paso 1: Entrar al portal de desarrolladores

Ingresar a:

```text
https://discord.com/developers/applications
```

Luego seleccionar:

```text
New Application
```

Colocar un nombre al bot, por ejemplo:

```text
Receptor MYRXA-REJX6
```

El nombre puede ser otro. No afecta al algoritmo.

## Paso 2: Crear el bot

Dentro de la aplicación creada:

```text
Bot → Add Bot
```

Después, copiar el **Token** del bot.

El token se usará en el archivo `.env`.

No compartir el token con nadie.

# 2\. Configurar permisos del bot

En Discord Developer Portal ir a:

```text
OAuth2 → URL Generator
```

## Scopes

Marcar:

```text
bot
applications.commands
```

## Bot Permissions

Marcar únicamente:

```text
View Channels
Send Messages
Attach Files
Read Message History
Use Slash Commands
Embed Links
```

No es necesario marcar:

```text
Administrator
Manage Server
Manage Channels
Manage Messages
Mention Everyone
```

## Privileged Gateway Intents

En la sección del bot, dejar apagado:

```text
Presence Intent: OFF
Server Members Intent: OFF
Message Content Intent: OFF
```

MYRXA-REJX6 usa comandos slash, por lo que no necesita leer mensajes normales del canal.

# 3\. Invitar el bot al servidor

Después de marcar los scopes y permisos, Discord generará un enlace en la parte inferior.

Copiar el enlace, abrirlo en el navegador y seleccionar el servidor donde se desea instalar el bot.

El bot debe quedar visible dentro del servidor de Discord.

# 4\. Obtener el ID del servidor

Para que los comandos aparezcan rápidamente, se recomienda colocar el ID del servidor en el archivo `.env`.

En Discord:

```text
Ajustes de usuario → Avanzado → Activar Modo desarrollador
```

Luego:

```text
Clic derecho sobre el servidor → Copiar ID
```

Ese ID se colocará en:

```text
DISCORD\_GUILD\_ID=
```

# 5\. Instalación del proyecto

Abrir una terminal dentro de la carpeta del proyecto y ejecutar:

```bash
pip install -r requirements.txt
```

# 6\. Configurar el archivo .env

El proyecto incluye:

```text
.env
```

Dentro del archivo `.env` colocar:

```text
DISCORD\_TOKEN=TU\_TOKEN\_DEL\_BOT
DISCORD\_GUILD\_ID=ID\_DE\_TU\_SERVIDOR
```

Ejemplo:

```text
DISCORD\_TOKEN=MTIzNDU2Nzg5...
DISCORD\_GUILD\_ID=123456789012345678
```

No colocar comillas.

No dejar espacios antes ni después del token.

# 7\. Ejecutar el bot

En la terminal, ejecutar:

```bash
python discord\_bot\_persona2.py
```

Si todo está correcto, debe aparecer un mensaje parecido a:

```text
MYRXA-REJX6 Persona 2 Bot activo como Receptor MYRXA-REJX6
```

Mientras esa terminal esté abierta, el bot estará funcionando.

Si se cierra la terminal, el bot se apaga.

# 8\. Uso en Discord

## Crear identidad de Persona 1

```text
/rej\_crear
```

Este comando crea la identidad criptográfica del usuario real.

## Ver estado

```text
/rej\_estado
```

Muestra si Persona 1 y Persona 2 simulada están creadas correctamente.

## Enviar mensaje cifrado

```text
/rej\_enviar\_p2 mensaje:Hola, este mensaje se cifra con MYRXA-REJX6
```

El bot genera un paquete cifrado y lo descifra como Persona 2 simulada.

## Ver paquete guardado

```text
/rej\_ver\_paquete paquete\_id:ID\_DEL\_PAQUETE
```

Muestra los datos principales del paquete cifrado.

## Ver proceso de descifrado

```text
/rej\_proceso\_descifrado paquete\_id:ID\_DEL\_PAQUETE
```

Este comando muestra el proceso paso a paso:

```text
1. Lectura del paquete.
2. Verificación de clave pública del emisor.
3. Validación de receptor, timestamp y anti-replay.
4. Regeneración de claves con ECDH + HKDF-SHA256.
5. Verificación HMAC-SHA256.
6. Verificación firma ECDSA.
7. Descifrado AES-CTR.
8. Descifrado IDEA-TCTR.
9. Recuperación del mensaje original.
```

También entrega un archivo JSON con el proceso completo.

## Reiniciar Persona 2 simulada

```text
/rej\_reset\_p2
```

Reinicia la identidad de la Persona 2 simulada.

# 9\. Reiniciar el proyecto como si fuera la primera vez

Si se desea borrar identidades, paquetes y mensajes anteriores, cerrar el bot y eliminar la carpeta:

```text
discord\_bot\_p2\_data
```

Luego volver a ejecutar:

```bash
python discord\_bot\_persona2.py
```

Después usar nuevamente:

```text
/rej\_crear
```

# 10\. Consideraciones sobre privacidad

El comportamiento de los mensajes depende del parámetro `ephemeral`.

Si en el código aparece:

```python
ephemeral=True
```

El mensaje solo será visible para quien ejecutó el comando.

Si aparece:

```python
ephemeral=False
```

El mensaje será visible en el canal para todos los usuarios con acceso.

Para una exposición, se puede usar `ephemeral=False` si se desea que el resultado quede visible en el canal. Para pruebas privadas, se recomienda `ephemeral=True`.

# 11\. Nota sobre el token del bot

El token del bot no se incluye por seguridad.

Si otra persona desea ejecutar el proyecto, debe crear su propio bot en Discord Developer Portal y colocar su propio token en el archivo `.env`.

No se debe compartir el archivo `.env`.

# 12\. Explicación corta para el informe

El usuario real actúa como Persona 1. El bot de Discord actúa como Persona 2 simulada. Discord funciona como canal telemático. El mensaje se cifra primero con IDEA-TCTR y luego con AES-CTR. El paquete final se protege mediante HMAC-SHA256 y se firma digitalmente con ECDSA. Finalmente, el bot verifica el paquete y descifra el mensaje, demostrando el funcionamiento del algoritmo MYRXA-REJX6 en una operación telemática real.

# Nombre del algoritmo

El algoritmo se denomina **MYRXA-REJX6**.

Su estructura es:

```text
ECC/ECDH → HKDF-SHA256 → IDEA-TCTR → AES-CTR → HMAC-SHA256 → ECDSA
```

El nombre **X6** representa sus seis componentes criptográficos principales.

