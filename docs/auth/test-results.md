# Pruebas y evidencias de autenticación

## Ejecución registrada

El 9 de diciembre de 2026, pytest ejecutó **40 casos y aprobó los 40** en Windows con CPython 3.13.13, SQLite 3.50.4 y pytest 9.0.3. La corrida terminó en 16,70 segundos con avisos tratados como errores. Los casos que usan almacenamiento crean bases SQLite temporales. Los controles de CSRF estuvieron habilitados. El caso de alta y primer acceso del administrador ejecutó scrypt con el costo de producción. Las demás pruebas de flujo reducen el costo de scrypt mediante la configuración de prueba.

```powershell
$authTestDir = Join-Path 'instance' ('pytest-' + [guid]::NewGuid().ToString('N'))
.venv\Scripts\python.exe -m pytest -ra -W error --junitxml=test-results.xml --basetemp $authTestDir
```

La corrida generó `test-results.xml` local, excluido por Git. Para repetirla desde un directorio limpio, crea primero `instance/` o usa el directorio temporal estándar según el [README](../../README.md#pruebas).

## Matriz de cumplimiento

| Requisito | Resultado | Evidencia |
|---|---|---|
| RF01 · Autenticación | Cumple. Backend verifica contraseña y estado, aplica límites y registra eventos a través del contrato. La sesión se concede tras MFA y se revoca al cerrar. | P01, P02 y pruebas de sesión, límites, CSRF y eventos |
| RF02 · MFA TOTP | Cumple. Vinculación autorizada, verificación, secreto cifrado, expiración, prevención de reutilización y restablecimiento administrativo. | P03 y pruebas de vinculación, vigencia y concurrencia |
| RF03 · Usuarios y roles | Cumple. Un administrador con MFA gestiona perfiles y credenciales. Se bloquean escaladas, se revocan sesiones y se conserva un administrador activo. | Pruebas administrativas, de perfil, restablecimiento y concurrencia |

## Matriz P01–P03

Las tres pruebas ejercitan rutas, renderizado, CSRF y almacenamiento usando el cliente WSGI real de Flask. Los códigos, las contraseñas y las claves se generan durante la prueba.

| ID | Objetivo | Precondiciones | Pasos ejecutados | Resultado esperado | Resultado obtenido | Estado | Evidencia automática |
|---|---|---|---|---|---|---|---|
| P01 | Confirmar que una contraseña válida exige MFA | Usuario activo ficticio con MFA vinculado y navegador anónimo | Abrir login, enviar credenciales válidas, abrir el formulario de verificación e intentar entrar a `/` directamente | Solicitud de TOTP, ruta privada bloqueada y sesión aún anónima | POST devolvió `302 /auth/mfa/verify`. El formulario devolvió `200`. La ruta privada redirigió a `/auth/login` y la cookie guardó solo el desafío de autenticación | Aprobada | `test_p01_valid_password_requires_second_factor` |
| P02 | Rechazar una contraseña incorrecta | Usuario activo ficticio y navegador anónimo | Abrir login, enviar contraseña incorrecta y solicitar `/` | Error genérico, sin desafío ni sesión completa | HTTP `401`, mensaje genérico, redirección de la ruta privada al acceso y ausencia de desafío e identidad en la sesión | Aprobada | `test_p02_wrong_password_is_rejected` |
| P03 | Rechazar un TOTP incorrecto tras la contraseña válida | Usuario ficticio con MFA y código de prueba distinto de los aceptables | Enviar contraseña válida, enviar el TOTP incorrecto e intentar entrar a `/` | Rechazo del código y acceso privado bloqueado | HTTP `401`, mensaje de verificación fallida, redirección al acceso y ausencia de usuario autenticado | Aprobada | `test_p03_wrong_totp_leaves_client_unauthenticated` |

Código de evidencia en [tests/auth/test_authentication.py](../../tests/auth/test_authentication.py).

## Pruebas complementarias ejecutadas

| Cobertura | Casos | Estado |
|---|---:|---|
| TOTP correcto, QR de vinculación, cifrado, reloj, reutilización, cancelación concurrente y caducidad del desafío | 10 | Aprobadas |
| Identidad, acceso con MFA pendiente, errores genéricos, limitación, CSRF, cookies, revocación, configuración, scrypt y eventos | 14 | Aprobadas |
| Altas, roles, departamentos, validación, escalada, último administrador, formularios obsoletos, MFA en recuperación y alta inicial | 13 | Aprobadas |

Los casos complementarios están en [test_mfa.py](../../tests/auth/test_mfa.py), [test_security.py](../../tests/auth/test_security.py) y [test_users.py](../../tests/auth/test_users.py).

## Evidencias visuales manuales

Estas capturas quedan por obtener. Usa un archivo SQLite separado y cuentas ficticias. Cubre la región del QR antes de capturar la pantalla. Excluye datos de sesión, cabeceras, contraseñas, códigos, valores de secretos, hashes completos y cargas cifradas completas.

| Pantalla o control | Cómo obtener la evidencia |
|---|---|
| Inicio de sesión | Abre `/auth/login` con el campo de contraseña vacío |
| Solicitud del segundo factor | Ingresa con una cuenta ficticia ya vinculada y captura el formulario TOTP vacío |
| Vinculación inicial | Ingresa con una cuenta ficticia nueva. Cubre por completo el QR y captura las instrucciones y el campo de confirmación vacío |
| Contraseña incorrecta | Envía un valor incorrecto y captura el mensaje genérico con el campo vacío |
| Código TOTP incorrecto | Envía un valor no válido y captura el mensaje de rechazo una vez vaciado el campo |
| Autenticación exitosa | Completa MFA con datos ficticios y captura «Mi cuenta» con MFA verificada |
| Gestión de usuarios y roles | Como administrador, captura el listado o el perfil ficticio con rol y departamento |
| Acceso administrativo denegado | Abre `/admin/users` como empleado o gerente autenticado y captura «Acceso denegado» |
| Hash de contraseñas | Captura el resultado de `pytest -v -k production_hash_policy`. El caso verifica scrypt y el hash sin imprimirlo |
| Protección del secreto TOTP | Captura el resultado de `pytest -v -k enrollment_requires`. La prueba verifica que el QR es restringido y que en base queda la carga cifrada |

Anota junto a cada imagen el ID asociado, la fecha y el paso observado. La verificación con una aplicación autenticadora física, las capturas y la ejecución mediante HTTPS quedan para la demostración y la integración.
