# SecureDocs Lite

Aplicación académica de gestión documental segura: autenticación con MFA TOTP, gestión de usuarios, criptografía documental y auditoría persistente. El módulo documental usa una política configurable de archivos ficticios, control por roles y departamento, y concesiones explícitas de lectura.

[Persona 2: matriz, diseño, demostración y evidencias](docs/documents/persona2.md).

## Criptografía y firma digital — Persona 3

En mi parte implementé AES-256-GCM, SHA-256, claves RSA-3072 protegidas, firma RSA-PSS y una interfaz funcional en `/crypto`, con pruebas P04–P07. Organicé mi trabajo en la rama `feature/cryptography`, basada en `dev`. Dejé la [entrega y guía de inicio](docs/crypto/README.md), el [informe técnico](docs/crypto/implementation.md), los [contratos de integración](docs/crypto/integration.md) y las [evidencias](docs/crypto/test-results.md).

Después de instalar las dependencias, ejecuta `.venv\Scripts\python.exe scripts/configure_crypto.py` para preparar la clave maestra independiente sin mostrar secretos. El script conserva las claves ya configuradas. Ejecuta después `flask init-db` usando el intérprete de `.venv`. La demostración original usaba TXT ficticios. Consulta la [política de carga documental de fase 3](docs/documents/upload-policy.md) para los formatos, los límites y la actualización de una base existente.

[Arquitectura del sistema](docs/arquitectura.md) · [P10: captura TLS](docs/https/P10.md) · [P11: auditoría](docs/audit/P11.md)

El [rediseño de la interfaz](docs/frontend/rediseno.md) documenta la navegación por rol, los indicadores, las pruebas y las capturas para el informe grupal.

## Desarrollo en equipo

`dev` es el destino de integración del equipo. La rama `integracion/criptografia-auditoria` reúne autenticación, criptografía y auditoría. Incorporé el trabajo documental que Moisés entregó en ZIP sobre esa base (`ab4812c`), en `feature/documents-authz`, sin modificar directamente `dev` ni `main`. El estado y la validación de esta incorporación están en el [informe de integración](docs/integracion/estado.md).

Para empezar, clona el repositorio y actualiza las referencias remotas.

```powershell
git clone https://github.com/MartinCordero7/SecureDocs-Lite.git
Set-Location SecureDocs-Lite
git fetch origin
```

El trabajo está distribuido así:

| Integrante | Módulo | Rama de trabajo |
|---|---|---|
| Martín (Persona 1) | Autenticación, MFA y usuarios | `feature/auth-mfa` |
| Moisés (Persona 2) | Gestión documental y autorización; incorporación realizada por Ricardo | `feature/documents-authz` |
| Ricardo (Persona 3) | Criptografía y firma digital | `feature/cryptography` |
| Ariel (Persona 4) | HTTPS y auditoría | `feature/https-audit` |

Con la rama creada, sigue la puesta en marcha local y ejecuta la suite antes de modificar el código. Cuando tengas un cambio propio probado y listo para revisión, publícalo con `git push -u origin HEAD` y abre un pull request con base `dev`. El equipo revisa el resultado integrado antes de promoverlo a `main`. Consulta los [contratos por módulo y archivos compartidos](docs/auth/integration.md#puntos-de-entrada-por-módulo).

## Puesta en marcha local

Usa CPython 3.13. Desde la raíz del repositorio, en PowerShell, ejecuta:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-test.txt
```

Si tienes Python en el PATH pero careces de `py`, usa `python -m venv .venv`. En Linux o macOS usa `python3.13 -m venv .venv` y sustituye `.venv\Scripts\python.exe` por `.venv/bin/python`. Para ejecutar la aplicación sin pytest, instala `requirements.txt`.

Con uv en Windows, también puedes usar `uv venv .venv --python 3.13` y `uv pip sync requirements-test.txt --python .venv/Scripts/python.exe --require-hashes`.

Después de instalar las dependencias, genera las tres claves independientes con el script de configuración: sesiones, TOTP y clave maestra documental. En una instalación nueva configura cookies seguras para HTTPS. Si `.env` ya existe, conserva sus valores y añade únicamente las claves que falten. Si perdiste la clave maestra de documentos existentes, restaura su respaldo original en lugar de generar otra.

```powershell
.venv\Scripts\python.exe scripts/configure_crypto.py
.venv\Scripts\python.exe -m flask --app app init-db
```

Si la base todavía no tiene usuarios, ejecuta `.venv\Scripts\python.exe -m flask --app app create-admin`. El asistente solicita usuario, correo ficticio, departamento y una contraseña de 15 a 128 caracteres. Al ingresar por primera vez, vincula el autenticador mediante el QR.

El archivo por defecto es `instance/securedocs.sqlite3`. `SECUREDOCS_DATABASE` permite seleccionar otro nombre de archivo para una demo aislada. Antes de actualizar una instalación existente, respalda la base y conserva sus claves. `init-db` añade la tabla `document_read_grants` sin recifrar documentos ni modificar columnas existentes; no sustituye una herramienta de migraciones para futuros cambios de esquema. Conserva las claves de forma privada y estable entre arranques. En el entorno HTTPS, usa `SECUREDOCS_SECURE_COOKIE=1` e inyecta los secretos desde el entorno del servidor.

La política acepta TXT UTF-8 y PDF ficticios, hasta 10 MiB por archivo. `SECUREDOCS_DOCUMENT_ALLOWED_EXTENSIONS=txt` desactiva PDF; `SECUREDOCS_DOCUMENT_MAX_BYTES` permite reducir el límite. El validador PDF solo comprueba estructura básica y la aplicación descarga el archivo como adjunto.

## HTTPS local para el parcial

Con la base inicializada, configura `SECUREDOCS_SECURE_COOKIE=1` en `.env`. Desde la raíz del clon, genera un certificado autofirmado de desarrollo con OpenSSL 3. Ejecuta este bloque una sola vez por equipo local. La carpeta `instance` está excluida de Git.

```powershell
New-Item -ItemType Directory -Force instance/tls | Out-Null
if ((Test-Path instance/tls/localhost.key) -or (Test-Path instance/tls/localhost.pem)) {
    throw 'Ya hay material TLS en instance/tls. Comprueba si puedes reutilizarlo.'
}
openssl req -x509 -newkey rsa:3072 -sha256 -noenc -days 90 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' -keyout instance/tls/localhost.key -out instance/tls/localhost.pem
```

En cada sesión, inicia Flask con el certificado y la clave:

```powershell
.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 5443 --cert instance/tls/localhost.pem --key instance/tls/localhost.key
```

Abre [SecureDocs local](https://localhost:5443/). El navegador puede pedir confirmación porque el certificado es autofirmado. Para verificar el formulario desde otra terminal con confianza explícita en ese certificado, ejecuta:

```powershell
.venv\Scripts\python.exe -c "import ssl, urllib.request; ctx = ssl.create_default_context(cafile='instance/tls/localhost.pem'); print(urllib.request.urlopen('https://localhost:5443/auth/login', context=ctx).status)"
```

El resultado esperado es `200`. Con el servidor activo, inicia sesión con MFA y selecciona **Auditoría** en el menú de administrador. La [consulta local](https://localhost:5443/admin/audit) muestra primero los eventos más recientes, con fecha y hora UTC, usuario, acción, recurso y resultado. Al terminar la demostración, detén el servidor con Ctrl+C en la terminal que lo ejecuta.

## Pruebas

```powershell
.venv\Scripts\python.exe -m pytest -ra tests --junitxml=test-results.xml
```

En una terminal administrada que deniegue acceso al directorio temporal de pytest, puedes ejecutar con un directorio exclusivo por corrida:

```powershell
New-Item -ItemType Directory -Force -Path instance | Out-Null
$authTestDir = Join-Path 'instance' ('pytest-' + [guid]::NewGuid().ToString('N'))
.venv\Scripts\python.exe -m pytest -ra tests --basetemp $authTestDir --junitxml=test-results.xml
```

## Documentación

| Prueba del parcial | Cómo demostrarla |
|---|---|
| P10 · HTTPS | Abre la [captura en Wireshark](docs/https/evidencias/P10-localhost.pcapng). Localiza el saludo del cliente en el paquete 4 y la selección de TLS 1.3 en el paquete 6. El [informe de P10](docs/https/P10.md) explica cómo repetir la captura. |
| P11 · Auditoría | Completa un inicio de sesión como empleado e intenta abrir la lista de usuarios. Desde una sesión de administrador, localiza ambas operaciones en Auditoría. El [informe de P11](docs/audit/P11.md) incluye los resultados y el comando para repetir la prueba. |

- [Implementación y controles](docs/auth/implementation.md)
- [Contratos de integración](docs/auth/integration.md)
- [Diagramas Mermaid editables](docs/auth/diagrams.md)
- [Pruebas y guía de evidencias](docs/auth/test-results.md)
- [Procedimiento de validación manual para Windows](docs/auth/manual-validation.md)
- [Revisión técnica y estado de integración](docs/auth/review.md)
- [Borrador de informe y consolidación](docs/auth/report-section.md)
- [Cuatro diapositivas, guion y defensa](docs/auth/presentation.md)
