# Validación manual de RF01, RF02 y RF03 en Windows

## 1. Preparar una instancia local de prueba

Abre PowerShell en la raíz de SecureDocs Lite. Los comandos requieren Python 3.13 y uv. El nombre de SQLite se genera para esta ejecución y deja disponibles los datos de otras instancias. Si ya tienes el entorno virtual, se reutiliza.

```powershell
if (-not (Test-Path -LiteralPath '.venv\Scripts\python.exe')) {
    uv venv .venv --python 3.13
}
uv pip sync requirements-test.txt --python .venv/Scripts/python.exe --require-hashes

if (-not (Test-Path -LiteralPath '.env')) {
    .\.venv\Scripts\python.exe -c "from pathlib import Path; from secrets import token_urlsafe; from cryptography.fernet import Fernet; Path('.env').open('x', encoding='utf-8').write(f'SECUREDOCS_SECRET_KEY={token_urlsafe(48)}\nSECUREDOCS_TOTP_KEY={Fernet.generate_key().decode()}\nSECUREDOCS_SECURE_COOKIE=0\n')"
}

$env:SECUREDOCS_DATABASE = 'securedocs-demo-' + [guid]::NewGuid().ToString('N') + '.sqlite3'
$env:SECUREDOCS_SECURE_COOKIE = '0'
.\.venv\Scripts\python.exe -m flask --app app init-db
.\.venv\Scripts\python.exe -m flask --app app create-admin
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5000
```

Para el administrador ficticio puedes usar `admin.demo`, `admin.demo@example.com` y el departamento `Operaciones`. Usa una contraseña de 15 a 128 caracteres que puedas escribir con la entrada oculta. La variable de cookie desactiva `Secure` solo para el HTTP de loopback de esta sesión de PowerShell. Al acabar, presiona `Ctrl+C` y cierra esa terminal para descartar las variables de la demostración.

Abre `http://127.0.0.1:5000/auth/login`. En el primer acceso, vincula una aplicación autenticadora de prueba y comprueba que llegas a «Mi cuenta». Usa una ventana privada independiente para los usuarios de prueba. Cada código aceptado consume su intervalo de 30 segundos. Para volver a entrar o reautenticarte después de usar un código, espera el siguiente. Sincroniza el reloj del dispositivo y el del equipo.

## 2. P01 · Contraseña válida y MFA obligatorio

1. Cierra sesión y abre `/auth/login` con una cuenta ficticia que ya tenga MFA configurado.
2. Introduce el usuario y la contraseña correctos. Comprueba que aparece «Verifica tu identidad».
3. Con el código aún vacío, abre `http://127.0.0.1:5000/` o `/admin/users` en otra pestaña del mismo navegador. Comprueba que redirige a `/auth/login`.
4. Vuelve al formulario de verificación y usa un código nuevo. Comprueba que ahora aparece «Mi cuenta» con «Autenticación multifactor · Verificada».
5. Registra la pantalla de TOTP con el campo vacío, el resultado del acceso bloqueado y la pantalla de sesión completa. Si quieres mostrar el `302`, usa la pestaña Red con el registro preservado y captura solo el método, la ruta y el estado.

## 3. P02 · Contraseña incorrecta

1. Cierra sesión. Abre de nuevo `/auth/login`.
2. Usa un usuario ficticio válido y escribe una contraseña errónea.
3. Comprueba el HTTP `401` del POST y el mensaje «No se pudo iniciar sesión con las credenciales proporcionadas».
4. Visita `/` directamente y comprueba que redirige al formulario.
5. Captura el mensaje con el campo de contraseña vacío. Si registras el estado HTTP, recorta las cabeceras y el cuerpo de la petición.

## 4. P03 · TOTP incorrecto

1. Inicia sesión con la contraseña correcta de la cuenta ficticia ya vinculada.
2. En la pantalla TOTP, introduce seis dígitos que difieran del código vigente y del inmediatamente anterior del autenticador.
3. Comprueba que el POST devuelve `401` con «No se pudo verificar el código». Abre `/` y comprueba que redirige al login.
4. Captura el mensaje con el campo de código vacío. Como control positivo, vuelve a la verificación e introduce un código vigente que aún no hayas usado.

## 5. Gestión de usuarios y roles

1. Con una sola cuenta administradora activa, abre su ficha desde «Usuarios». Intenta desactivar la cuenta y, en un intento separado, cambiar el rol a Empleado. Ambos cambios deben mostrar el conflicto `409` y conservar el rol y estado originales.
2. En «Usuarios → Crear usuario», da de alta tres cuentas ficticias con correos únicos, departamentos y estados activos. Selecciona Administrador, Gerente y Empleado, respectivamente. Confirma el rol y el departamento guardados en cada ficha.
3. Ingresa con cada cuenta en un perfil privado separado. Verifica la vinculación inicial y la renovación de la contraseña temporal. Visita `/admin/users` directamente. El Administrador recibe `200`. Gerente y Empleado reciben `403` y «Acceso denegado». Prueba también la URL de edición copiada desde la sesión del Administrador.
4. Como administrador, cambia el departamento de un usuario ficticio con sesión abierta. Al recargar su perfil privado debe volver al acceso. Confirma el nuevo departamento iniciando sesión otra vez.
5. Para probar la protección de una edición antigua, abre la ficha de edición de un usuario ficticio en dos pestañas. Desactívalo en la primera y guarda los valores antiguos en la segunda. Debe aparecer un conflicto `409`. Recarga la ficha para comprobar que sigue inactivo.
6. Abre «Restablecer contraseña» de una cuenta ficticia. Confirma con tu propia contraseña y un **TOTP nuevo de tu cuenta administradora**. Asigna una temporal distinta. Verifica que se revoca la sesión anterior y que el usuario conserva el autenticador y debe cambiar la temporal.
7. Repite con «Restablecer MFA» y otro TOTP nuevo del administrador. La cuenta afectada debe volver a vincularse antes de renovar su contraseña e iniciar sesión. Pausa cualquier grabación mientras esté visible el QR.

## 6. Capturas para el informe

| Requisito | Capturas sugeridas |
|---|---|
| RF01 | Formulario de acceso, P01 con redirección desde la ruta privada, error de P02 y pantalla tras una sesión completa. Para el hash scrypt, captura el resultado de pytest filtrado a `production_hash_policy`. |
| RF02 | Instrucciones de vinculación con toda la zona del QR fuera del recorte, formulario TOTP vacío, rechazo de P03 y «Verificada». Para cifrado y no reutilización, captura el resultado de pytest filtrado a `enrollment_requires or reused_totp`. |
| RF03 | Listado con las tres cuentas ficticias, ficha con rol y departamento, pantalla `403` como Gerente y como Empleado, protección del último administrador y confirmación del restablecimiento. |

Registra ID, fecha, resultado y rol junto a cada captura. Excluye de la imagen los QR activos, contraseñas, códigos, cookies, contenido de peticiones, claves, hashes y datos personales. Usa los resultados de pytest como evidencia automática y estas capturas como evidencia manual de navegador y autenticador.
