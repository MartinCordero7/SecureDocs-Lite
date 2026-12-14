# Instalación, demostración y defensa de Persona 3

## Preparar otra copia del proyecto

Preparé mi entrega en `feature/cryptography`, basada en `dev`, y mantuve `main` sin cambios. Para reproducir mi entorno en una instalación nueva con Python 3.13, sigo estos pasos:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-test.txt
.venv\Scripts\python.exe scripts/configure_crypto.py
.venv\Scripts\python.exe -m flask --app app init-db
.venv\Scripts\python.exe -m flask --app app create-admin
.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1
```

En mi equipo el lanzador `py` no detectó intérpretes, pero encontré Python 3.14.7 instalado. Creé `.venv` con ese intérprete y validé las pruebas con él. Para recrearlo aquí, utilizo el ejecutable instalado:

```powershell
& "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe" -m venv .venv
```

`configure_crypto.py` añade las claves que falten a `.env` y conserva las existentes. No muestra secretos. En un `.env` nuevo configura cookie sin Secure para HTTP exclusivamente local. Cuando se incorpore HTTPS, utilizar `SECUREDOCS_SECURE_COOKIE=1` con la configuración de Persona 4. El script es para la preparación inicial; si se pierde una clave de una instalación con documentos, restaurar la copia segura original en lugar de generar otra.

`init-db` crea las tablas que falten sin borrar datos. `create-admin` solicita una contraseña por entrada oculta y solo funciona si todavía no hay usuarios. Conserva `.env` y los respaldos fuera del repositorio. No compartas el archivo de base de datos de uso real como evidencia.

## Usuarios para la demostración

1. Abre `http://127.0.0.1:5000/`, inicia sesión como administrador y vincula una aplicación TOTP usando el QR. No publiques el QR ni los códigos.
2. En Usuarios, crea `empleado.demo`, rol Empleado, departamento `Operaciones`, correo ficticio `empleado.demo@example.com` y una contraseña temporal.
3. Crea `gerente.demo`, rol Gerente, departamento `Operaciones`, correo ficticio `gerente.demo@example.com` y otra contraseña temporal.
4. Entra una primera vez con cada usuario, vincula MFA y renueva la contraseña temporal cuando se solicite. Puedes usar dos perfiles de navegador para conservar ambas sesiones.

Usa solo los archivos ficticios de `docs/crypto/samples`. El administrador prepara cuentas; las operaciones de contenido se hacen con empleado o gerente autorizado.

## Demostración de P04–P07

| Paso | Cuenta | Acción y comprobación | Evidencia visual sugerida |
|---|---|---|---|
| P04 | Empleado | Documentos y firmas → Cargar documento TXT → elegir original.txt y clasificación Confidencial. Abrir la ficha y descargar. El archivo descargado debe coincidir byte a byte | Ficha con AES-256-GCM, SHA-256 e identificador; registro técnico P04 muestra el BLOB cifrado |
| P05 | Empleado | En la ficha, adjuntar alterado.txt en Verificar integridad y firmas | `NO COINCIDE: archivo alterado`; almacenamiento original todavía íntegro |
| Preparar firma | Empleado | Seleccionar gerente.demo en Asignar gerente y confirmar | Asignación registrada en la ficha; explica que también autoriza la lectura al gerente |
| P06 | Gerente | Mis claves de firma → Generar una nueva clave RSA. Abrir documento asignado, firmar y verificar sin copia o con original.txt | Firma `VÁLIDA`, integridad `VÁLIDA` y huella pública |
| P07 | Gerente | Adjuntar alterado.txt al mismo documento firmado | Hash `NO COINCIDE` y firma `INVÁLIDA` |
| Rotación | Gerente | Generar otra clave y volver a verificar la firma ya guardada | Firma histórica válida; clave anterior retirada |
| Permisos del módulo | Administrador u otra cuenta | Intentar abrir la URL del documento del empleado | Acceso denegado. Este control complementa la validación; no reemplaza P08/P09 del equipo |

Para comprobar que la descarga es idéntica en PowerShell, indica las rutas reales de original y descarga:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'docs/crypto/samples/original.txt'
Get-FileHash -Algorithm SHA256 -LiteralPath "$env:USERPROFILE\Downloads\original.txt"
```

Los dos hashes deben coincidir. El hash de `alterado.txt` debe ser diferente. No edites la base normal para simular ataques; las pruebas automatizadas ya realizan las alteraciones sobre bases aisladas.

## Guion de defensa de aproximadamente cuatro minutos

**0:00–0:45 — problema y arquitectura.** “Mi módulo protege confidencialidad, integridad y autenticidad. Reutilizo la sesión con MFA. Antes de descifrar o firmar se validan en el backend los permisos y la sesión vigente. Un administrador no recibe permiso documental automático”. Muestra el diagrama de integración.

**0:45–1:40 — AES y P04.** Carga original.txt como empleado y descarga. “Genero una clave AES de 256 bits por documento, nonce de 96 bits y etiqueta de 128 bits. La clave de datos se guarda envuelta con una clave maestra externa. Los metadatos relevantes se autentican como AAD. El original no se persiste en claro”. Muestra la evidencia técnica de tamaños y la descarga idéntica.

**1:40–2:15 — SHA-256 y P05.** Adjunta alterado.txt. “El hash se calcula sobre los bytes originales. La comparación detecta el cambio de 100 a 900. SHA-256 no cifra el contenido ni identifica por sí solo al firmante”.

**2:15–3:15 — RSA y P06/P07.** Como gerente asignado, firma y verifica el original; después verifica la copia alterada. “Firmo un manifiesto que vincula el hash, UUID, firmante, clave y fecha. Uso RSA-PSS con SHA-256. La clave pública verifica; la privada permanece cifrada en el servidor. El ID del firmante se obtiene de la sesión”.

**3:15–4:00 — claves y límites.** Muestra claves activas e históricas y la suite. “La rotación RSA conserva la verificación histórica. La clave maestra requiere respaldo y no se cambia directamente. La firma es gestionada por el servidor; no hay PKI ni custodia exclusiva de la privada por el usuario. La gestión documental definitiva y el HTTPS se consolidan con el equipo”.

## Preguntas frecuentes de defensa

| Pregunta | Respuesta |
|---|---|
| ¿Por qué AES-GCM? | Combina cifrado eficiente y autenticación del cifrado y AAD, con rechazo si falla la etiqueta. |
| ¿Para qué SHA-256 si GCM ya autentica? | Permite identificar y comparar los bytes originales y vincularlos a una firma verificable. El hash por sí solo no protege frente a quien pueda sustituir hash y contenido. |
| ¿Qué se firma exactamente? | Un manifiesto canónico con SHA-256 del documento, UUID, ID de firmante, ID de clave y fecha, mediante RSA-PSS/SHA-256. |
| ¿Se repite el nonce? | Cada cifrado genera un nonce aleatorio nuevo; cada documento tiene además una clave de datos nueva. No hay una constante compartida para nonces. |
| ¿Qué ocurre si cambia un byte cifrado? | Falla la autenticación GCM; no se devuelve el original. |
| ¿Qué pasa si se pierde la clave maestra? | No se recuperan los documentos ni las privadas RSA con una clave nueva; hace falta el respaldo de la clave original. |
| ¿El administrador puede descargar todos los documentos? | El rol administrador no concede ese permiso en la política del módulo. |
| ¿Por qué se conserva la clave pública anterior? | Las firmas previas se verifican con la clave que las generó, aunque ya no se use para nuevas firmas. |
| ¿Qué falta integrar? | El modelo y política completos de Persona 2 y la configuración HTTPS y persistencia de auditoría de Persona 4. |
