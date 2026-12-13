# SecureDocs Lite

Proyecto académico de Seguridad Informática. Incluye autenticación, MFA TOTP, gestión de usuarios y el módulo de criptografía y firma digital de Persona 3.

## Criptografía y firma digital — Persona 3

En mi parte implementé AES-256-GCM, SHA-256, claves RSA-3072 protegidas, firma RSA-PSS y una interfaz funcional en `/crypto`, con pruebas P04–P07. Organicé mi trabajo en la rama `feature/cryptography`, basada en `dev`. Dejé la [entrega y guía de inicio](docs/crypto/README.md), el [informe técnico](docs/crypto/implementation.md), los [contratos de integración](docs/crypto/integration.md) y las [evidencias](docs/crypto/test-results.md).

Después de instalar las dependencias, ejecuta `.venv\Scripts\python.exe scripts/configure_crypto.py` para preparar la clave maestra independiente sin mostrar secretos. El script conserva las claves ya configuradas. Ejecuta después `flask init-db` usando el intérprete de `.venv`. El flujo de demostración usa TXT ficticios de hasta 10 MiB; la integración documental definitiva se coordina con Persona 2.

## Desarrollo en equipo

`main` conserva la implementación verificada de RF01–RF03 en el commit `3716bd4`. `dev` es la base para integrar los módulos del equipo. La rama `feature/auth-mfa` conserva la entrega original de autenticación.

Para empezar, clona el repositorio y actualiza las referencias remotas.

```powershell
git clone https://github.com/MartinCordero7/SecureDocs-Lite.git
Set-Location SecureDocs-Lite
git fetch origin
```

Desde la raíz del repositorio, ejecuta el comando que corresponda a tu módulo.

| Integrante | Módulo | Crear rama desde `origin/dev` |
|---|---|---|
| Persona 2 | Gestión documental y autorización | `git switch --no-track -c feature/documents-authz origin/dev` |
| Persona 3 | Criptografía documental | `git switch --no-track -c feature/cryptography origin/dev` |
| Persona 4 | HTTPS y auditoría | `git switch --no-track -c feature/https-audit origin/dev` |

Con la rama creada, sigue la puesta en marcha local y ejecuta la suite antes de modificar el código. Cuando tengas un cambio propio probado y listo para revisión, publícalo con `git push -u origin HEAD` y abre un pull request con base `dev`. El equipo revisa el resultado integrado antes de promoverlo a `main`. Consulta los [contratos por módulo y archivos compartidos](docs/auth/integration.md#puntos-de-entrada-por-módulo).

## Puesta en marcha local

Usa CPython 3.13. Desde la raíz del repositorio, en PowerShell, ejecuta:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-test.txt
```

Si tienes Python en el PATH pero careces de `py`, usa `python -m venv .venv`. En Linux o macOS usa `python3.13 -m venv .venv` y sustituye `.venv\Scripts\python.exe` por `.venv/bin/python`. Para ejecutar la aplicación sin pytest, instala `requirements.txt`.

Con uv en Windows, también puedes usar `uv venv .venv --python 3.13` y `uv pip sync requirements-test.txt --python .venv/Scripts/python.exe --require-hashes`.

En una instalación nueva, genera `.env` con dos claves independientes. El comando escribe directamente en el archivo y se detiene si ya existe. Usa la cookie sin `Secure` únicamente para esta demostración HTTP local.

```powershell
.venv\Scripts\python.exe -c "from pathlib import Path; from secrets import token_urlsafe; from cryptography.fernet import Fernet; Path('.env').open('x', encoding='utf-8').write(f'SECUREDOCS_SECRET_KEY={token_urlsafe(48)}\nSECUREDOCS_TOTP_KEY={Fernet.generate_key().decode()}\nSECUREDOCS_SECURE_COOKIE=0\n')"
.venv\Scripts\python.exe -m flask --app app init-db
.venv\Scripts\python.exe -m flask --app app create-admin
.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1
```

Abre `http://127.0.0.1:5000/`. El asistente del administrador solicita usuario, correo, departamento y una contraseña de 15 a 128 caracteres con entrada oculta y confirmación. Solo funciona con una base sin usuarios. Usa un correo ficticio como `admin@example.com` y vincula un autenticador al ingresar.

El archivo por defecto es `instance/securedocs.sqlite3`. `SECUREDOCS_DATABASE` permite seleccionar otro nombre de archivo para una demo aislada. Conserva las claves de forma privada y estable entre arranques. En el entorno HTTPS, usa `SECUREDOCS_SECURE_COOKIE=1` e inyecta los secretos desde el entorno del servidor.

## Pruebas

```powershell
.venv\Scripts\python.exe -m pytest -ra tests/auth --junitxml=test-results.xml
```

En una terminal administrada que deniegue acceso al directorio temporal de pytest, puedes ejecutar con un directorio exclusivo por corrida:

```powershell
New-Item -ItemType Directory -Force -Path instance | Out-Null
$authTestDir = Join-Path 'instance' ('pytest-' + [guid]::NewGuid().ToString('N'))
.venv\Scripts\python.exe -m pytest -ra tests/auth --basetemp $authTestDir --junitxml=test-results.xml
```

## Documentación

- [Implementación y controles](docs/auth/implementation.md)
- [Contratos de integración](docs/auth/integration.md)
- [Diagramas Mermaid editables](docs/auth/diagrams.md)
- [Pruebas y guía de evidencias](docs/auth/test-results.md)
- [Procedimiento de validación manual para Windows](docs/auth/manual-validation.md)
- [Revisión técnica y estado de integración](docs/auth/review.md)
- [Borrador de informe y consolidación](docs/auth/report-section.md)
- [Cuatro diapositivas, guion y defensa](docs/auth/presentation.md)
