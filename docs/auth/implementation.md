# Implementación del módulo de autenticación

## Diagnóstico y alcance

El directorio de trabajo contenía únicamente `.git`. El índice y el árbol de trabajo estaban vacíos, `main` carecía de commits y la consulta de referencias al remoto `origin` terminó sin encontrar ramas. Tampoco había convenciones, dependencias, modelos ni contratos previos. Se eligió una rama inicial `feature/auth-mfa` en el repositorio existente y una aplicación Flask modular.

El módulo identifica al actor de una operación, exige contraseña y TOTP, y ofrece administración de cuentas. Las operaciones documentales, sus políticas RBAC y ABAC, la criptografía documental, HTTPS y la persistencia de auditoría quedan en los módulos del equipo.

## Arquitectura y dependencias

La fábrica `app.create_app` crea la aplicación, configura las extensiones compartidas y registra los blueprints `auth` y `users`. Las rutas usan formularios Flask-WTF y plantillas Jinja. Los servicios de autenticación y administración concentran las transiciones de estado. Flask-Login consulta la cuenta mediante una autorización vigente en SQLite. El adaptador de auditoría recibe un callable opcional.

| Tecnología | Uso y justificación |
|---|---|
| Python 3.13, Flask y Flask-Login | Fábrica de aplicación, blueprints y carga de identidad por solicitud |
| Flask-SQLAlchemy y SQLite | ORM parametrizado y transacciones entre solicitudes y procesos que comparten el archivo |
| Flask-WTF, WTForms y email-validator | Formularios, listas de campos permitidos, CSRF y validación de correo sin consultas DNS |
| Werkzeug | Derivación y verificación scrypt mediante una biblioteca estándar del ecosistema |
| PyOTP, qrcode y Pillow | TOTP interoperable y generación de PNG en memoria |
| Cryptography | Fernet para cifrado autenticado del secreto TOTP |
| Jinja, HTML, CSS y Bootstrap 5.3.8 | Formularios responsivos en español y CSS servido localmente |
| python-dotenv y pytest | Configuración local de Flask y pruebas reproducibles |

Las dependencias directas están en `requirements.in` y `requirements-test.in`. Los archivos `.txt` fijan dependencias directas y transitivas con hashes. El CSS de Bootstrap se incorporó con su licencia MIT y se verificó con el SHA-384 publicado. [Distribución oficial de Bootstrap](https://getbootstrap.com/docs/5.3/getting-started/download/).

## Modelo de datos

| Tabla | Contenido |
|---|---|
| `users` | ID entero, usuario y correo únicos, hash de contraseña, rol, departamento, estado, cifrado TOTP, último paso aceptado, obligación de renovar contraseña, versión de autenticación y fechas |
| `auth_challenges` | Hash de referencia opaca, usuario, versión, expiración, secreto de vinculación cifrado y marca de segundo factor comprobado |
| `auth_sessions` | Hash de referencia opaca, usuario, versión y expiración de la sesión |
| `auth_attempt_buckets` | Clave HMAC por grupo de intentos, contador y fin de ventana |

SQLite comprueba unicidad y claves foráneas y limita los roles a `ADMIN`, `MANAGER` y `EMPLOYEE`. Las fechas son segundos Unix en UTC. El departamento es un texto validado, recortado y normalizado a Unicode NFC. La identidad pública se construye con campos explícitos. Los formularios y páginas administrativas emplean listas de campos permitidos.

## Inicio de sesión y TOTP

1. El backend aplica límites por usuario normalizado y dirección de origen. Verifica la contraseña con scrypt y exige una cuenta activa. Una búsqueda sin usuario ejecuta un hash de verificación ficticio. Los fallos de credenciales devuelven el mismo mensaje.
2. Una contraseña válida crea un desafío de cinco minutos. El navegador recibe en la sesión firmada una referencia aleatoria al desafío, que se almacena como hash en SQLite. La identidad sigue siendo anónima.
3. En la primera vinculación, PyOTP genera un secreto aleatorio de 160 bits. Se guarda cifrado con Fernet y se genera un QR PNG en memoria, con una URI de aprovisionamiento para una aplicación compatible. La imagen tiene `Cache-Control: no-store` y solo se sirve mientras está vigente el desafío de vinculación. El secreto en texto se usa transitoriamente en memoria y el QR lo codifica para que el autenticador lo pueda importar.
4. El backend valida seis dígitos con el paso actual o el inmediatamente anterior, en intervalos de 30 segundos. El paso anterior cubre el cambio de intervalo mientras se escribe el código. Se rechazan pasos futuros y pasos iguales o anteriores al último aceptado. El control de reutilización y la concesión de sesión se realizan con el bloqueo de escritura de SQLite en la misma transacción. [RFC 6238, secciones 5.2 y 6](https://www.rfc-editor.org/rfc/rfc6238.html).
5. Cuando se usó una contraseña temporal, se mantiene la identidad anónima mientras se completa el cambio. La aplicación exige una contraseña distinta y vuelve a verificar la vigencia del desafío antes de guardar el nuevo hash.
6. Finalizado el proceso, la aplicación elimina el desafío, emite una nueva referencia de sesión opaca derivada del desafío mediante HMAC con la clave de sesión y registra la identidad con Flask-Login. La autorización tiene una expiración absoluta de ocho horas y reemplaza el contenido de la cookie anterior. Un POST de cierre elimina la autorización y limpia la cookie. Si la cancelación coincide con la respuesta MFA, el servidor puede revocar la autorización asociada aun cuando el desafío ya se haya consumido.

## Administración y recuperación

`/admin/users` exige MFA completo y el rol Administrador. El módulo permite crear, listar, consultar y editar cuentas, asignar rol y departamento, cambiar el estado y restablecer credenciales. Una transacción SQLite serializa la comprobación y escritura al modificar administradores activos. Los formularios de edición y recuperación exigen la versión del perfil que el administrador abrió y devuelven `409` si quedó obsoleta. Los cambios de perfil, rol, departamento, estado y credenciales revocan las autorizaciones y desafíos del usuario afectado.

Para una recuperación, verifica la identidad de la persona por el canal acordado por el equipo. Un administrador autenticado debe confirmar con su propia contraseña y un TOTP vigente de un intervalo que aún no haya usado. Luego asigna una temporal nueva y la entrega al destinatario por un canal verificado. El consumo del TOTP y el cambio de credenciales se guardan en la misma transacción. El restablecimiento de contraseña conserva el autenticador actual. El restablecimiento de MFA invalida también la contraseña anterior y obliga a vincular un autenticador nuevo. En ambos casos, el destinatario establece su propia contraseña después de verificar TOTP. Genera una contraseña temporal independiente para cada entrega y coordina con el usuario para que complete el cambio al recibirla.

## Controles de seguridad

- Scrypt `N=2^17, r=8, p=1` con sal generada por Werkzeug. La política de alta y renovación admite entre 15 y 128 caracteres. [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- Límite persistente por origen y cuenta en ventanas fijas de cinco minutos. Cada ámbito admite cinco intentos por cuenta y treinta por origen. Los ámbitos son contraseña, MFA y renovación. Se reserva el intento antes de la verificación y se devuelve `429` con `Retry-After` al exceder el límite.
- Cookies host-only con `HttpOnly`, `SameSite=Lax` y `Secure` por defecto. Se usa una opción explícita para HTTP local. CSRF protege solicitudes mutables, incluidas las de acceso y cierre. Las redirecciones usan destinos internos fijos.
- La firma de sesión y Fernet usan claves externas independientes. Los tickets se guardan como hashes de tokens aleatorios. Las vistas sensibles tienen política de contenido de mismo origen y evitan el almacenamiento en caché de HTML y del QR.
- El usuario activo, la versión y la sesión se validan en el servidor. Las mutaciones administrativas revalidan el permiso dentro de la transacción. Las rutas asignan únicamente campos conocidos y las vistas escapan los datos de perfil.

## Dificultades y límites

La vinculación y la verificación comparten un flujo pendiente, lo que requirió distinguir el desafío de una sesión completa y consumir cada paso TOTP de forma atómica. Se verificaron dos intentos simultáneos con el mismo código y dos cambios administrativos simultáneos. Para las pruebas en la terminal administrada de Windows se usó un directorio temporal dentro de `instance/`.

SQLite está previsto para una instancia académica y serializa las escrituras. El límite por origen utiliza la dirección que entrega WSGI. Si un proxy concentra el tráfico, la Persona 4 debe acordar la extracción segura del origen y dimensionar la concurrencia de verificaciones scrypt. Una ventana fija admite ráfagas en su frontera y un origen externo puede consumir la cuota de una cuenta conocida.

TOTP requiere relojes sincronizados y puede divulgarse por phishing. El cambio de claves de cifrado exige un procedimiento de migración o una nueva vinculación. No hay códigos de recuperación ni recuperación autónoma si se pierde el segundo factor del único administrador. `init-db` crea tablas ausentes. La evolución del esquema con datos existentes requerirá migraciones. La entrega de credenciales temporales y la verificación de identidad durante una recuperación son procedimientos del equipo.

## Instalación y ejecución

Sigue la [puesta en marcha](../../README.md). Usa `flask --app app init-db` para inicializar y `flask --app app create-admin` para crear el primer administrador con contraseña oculta. Ejecuta `python -m pytest -ra tests/auth --junitxml=test-results.xml` en el entorno virtual para repetir las pruebas. La [matriz](test-results.md) identifica precondiciones, pasos y evidencias de P01–P03.

## Mensajes de commit propuestos

- `feat(auth): add secure login, TOTP and user administration`
- `test(auth): verify RF01–RF03 and session revocation`
- `docs(auth): document integration, test results and defense material`
