# Contratos de integración del módulo de autenticación

## Puntos de entrada por módulo

| Integrante | Entradas compartidas | Uso en su módulo |
|---|---|---|
| Persona 2 · Documentos y autorización | `app/auth/decorators.py` con `fully_authenticated`, `roles_required()` y `get_identity()`. `app/auth/models.py` con `User` y `Role`. `app/extensions.py` con `db`. | Registra el blueprint documental en la fábrica. Usa `users.id` para las referencias persistentes al usuario y toma `id`, `role`, `department`, `is_active` y `mfa_complete` de la identidad del servidor. Evalúa la política de cada documento en su propio módulo. |
| Persona 3 · Criptografía | `get_identity()`, `fully_authenticated` y `roles_required()` en `app/auth/decorators.py`, más el identificador `User.id` de `app/auth/models.py`. | La vista que autoriza una operación entrega al servicio criptográfico el `id` verificado del actor o firmante. Puede usar `username` y `role.value` para mostrar o registrar la operación. Coordina con la Persona 2 la autorización y la persistencia documental. |
| Persona 4 · HTTPS y auditoría | `create_app(audit_sink=...)` en `app/__init__.py`. `AuditSink`, `AuditEvent`, `Action` y `Result` en `app/auth/audit.py`. `roles_required(Role.ADMIN)` para la consulta de auditoría. | Conecta el receptor con la persistencia de auditoría, acepta actores anónimos y conserva las fechas en UTC. Configura cookies seguras y el proxy de confianza con las variables de entorno de la instancia. |

Para clonar, instalar y crear la rama de cada integrante, consulta el [README de desarrollo](../../README.md#desarrollo-en-equipo).

## Archivos compartidos que requieren coordinación

| Archivo o área | Acuerdo de integración |
|---|---|
| `app/__init__.py` | Coordinar el registro de blueprints e importación de modelos, la conexión de auditoría y la configuración del proxy. Cada módulo mantiene sus rutas en su propio blueprint. |
| `app/extensions.py`, `app/auth/models.py` y comando `init-db` | Compartir la instancia `db`, mantener estable la referencia a `users.id` y acordar cómo incorporar modelos nuevos. `init-db` crea tablas ausentes. Un cambio de esquema existente requiere un plan de migración. |
| `app/auth/decorators.py` y `app/auth/audit.py` | Coordinar los cambios de firma, roles, atributos y eventos antes de integrar los consumidores. Mantener los contratos que usan las pruebas de autenticación. |
| `app/templates/base.html` y recursos estáticos comunes | Acordar navegación, bloques Jinja y nombres de recursos si hay cambios compartidos. Las plantillas específicas pueden vivir en el directorio de cada módulo. |
| `requirements.in`, `requirements-test.in` y sus `.txt` | Acordar cambios de dependencias y regenerar los archivos con hashes desde las entradas actualizadas de `dev`. |
| `.env.example`, `.gitignore` y configuración de ejecución | Acordar nombres de variables, rutas locales, secretos de cada módulo y configuración de cookies HTTPS. El ejemplo contiene valores de configuración y los secretos se generan por instancia. |
| `README.md`, `docs/auth/integration.md` y pruebas de integración | Mantener los comandos de instalación y las interfaces sincronizados cuando una integración cambie el arranque o los contratos. |

## Identidad para gestión documental y criptografía

Usa el mismo proceso Flask y registra los blueprints de tu módulo en `app.create_app`. Para persistencia dentro del monolito, importa el ORM desde `app.extensions.db`. Para una referencia a la persona propietaria o firmante, usa el ID entero de `users.id`.

| Interfaz | Comportamiento |
|---|---|
| `app.auth.decorators.fully_authenticated` | Decorador para cualquier usuario activo con sesión vigente, MFA completo y cambio de contraseña temporal resuelto |
| `app.auth.decorators.roles_required(*roles)` | Aplica lo anterior y exige uno de los roles indicados. Acepta miembros de `Role` o su valor interno |
| `app.auth.decorators.get_identity()` | Devuelve un `Identity` inmutable o `None` si el usuario carece de una sesión completa |
| `flask_login.current_user` | Usuario cargado por el backend o identidad anónima. Usa `get_identity()` para devolver atributos a una vista o API |

Los decoradores redirigen los accesos anónimos a `/auth/login` y devuelven `403` si el rol autenticado carece de permiso. Para una API propia que requiera JSON, consulta `get_identity()` y traduce el resultado a una respuesta `401` o `403` en el módulo correspondiente.

| Atributo de `Identity` | Tipo y significado |
|---|---|
| `id` | `int`, identificador persistente de cuenta |
| `username` | `str`, nombre de cuenta canónico y actual |
| `role` | `Role`, enum de cadena con valores `ADMIN`, `MANAGER`, `EMPLOYEE` |
| `department` | `str`, departamento almacenado en el servidor |
| `is_active` | `bool`, cuenta activa en la validación actual |
| `mfa_complete` | `bool`, `True` para todas las identidades completas devueltas por el contrato |

**Persona 2.** En una ruta documental, obtén la identidad antes de evaluar propiedad, asignaciones, clasificaciones y departamento. Compara el departamento con los valores canónicos acordados por el equipo. El rol `ADMIN` concede administración de usuarios. El permiso de leer un documento se decide con la política de ese recurso.

```python
from flask import abort

from app.auth.decorators import fully_authenticated, get_identity


@documents.get("/<int:document_id>")
@fully_authenticated
def view(document_id):
    document = load_document(document_id)
    actor = get_identity()
    if not may_read_document(actor, document):
        abort(403)
    return render_document(document)
```

**Persona 3.** Obtén `actor.id`, `actor.username`, `actor.role` y `actor.mfa_complete` en la ruta que autorice la operación. Para una firma, entrega `actor.id` al servicio criptográfico una vez comprobada la política del documento. Usa la identidad del backend para el firmante aunque la petición contenga campos con ese propósito.

```python
from app.auth.decorators import get_identity, roles_required
from app.auth.models import Role


@documents.post("/<int:document_id>/sign")
@roles_required(Role.MANAGER)
def sign(document_id):
    actor = get_identity()
    document = require_assigned_document(document_id, actor.id)
    return sign_document(document, signer_id=actor.id)
```

Las funciones documentales de los ejemplos representan puntos de integración de las Personas 2 y 3. `get_identity()` representa el estado validado al entrar en la solicitud. Si una escritura documental exige que la autorización siga vigente al confirmar, revalida la sesión y la política dentro de la transacción de la operación. El helper interno `app.auth.sessions.session_user(transaction)` devuelve la cuenta vigente para una sesión SQLAlchemy con el bloqueo de escritura adquirido.

## Eventos para la Persona 4

`app.auth.audit.AuditSink` es `Callable[[AuditEvent], None]`. Pasa el callable a la fábrica. El receptor decide la persistencia de auditoría y la política de fallos.

```python
from app import create_app


def audit_sink(event):
    audit_service.record(
        action=event.action.value,
        actor_id=event.actor_id,
        actor_username=event.actor_username,
        timestamp=event.timestamp,
        resource=event.resource,
        result=event.result.value,
    )


application = create_app(audit_sink=audit_sink)
```

El evento es inmutable. `timestamp` es `datetime` con UTC explícito. `resource` identifica una operación interna, endpoint o cuenta. `result.value` es `SUCCESS` o `FAILURE`. El actor puede ser nulo, por ejemplo al fallar las credenciales o al crear el administrador desde la CLI. Ante un fallo de contraseña, el contrato omite el identificador escrito por el cliente. Durante MFA puede identificar a una cuenta que ya validó su contraseña.

Para la futura pantalla de consulta de auditoría, usa `@roles_required(Role.ADMIN)` en cada ruta protegida.

| Acciones | Momento de emisión |
|---|---|
| `LOGIN_SUCCESS`, `LOGIN_FAILED` | Tras conceder sesión completa o tras rechazar el intento de contraseña |
| `MFA_SUCCESS`, `MFA_FAILED`, `MFA_ENABLED` | Aceptación, rechazo o confirmación de vinculación |
| `MFA_RESET`, `PASSWORD_RESET` | Tras confirmar la transacción administrativa. El restablecimiento MFA emite ambos eventos |
| `LOGOUT` | Después de revocar una sesión autenticada |
| `USER_CREATED`, `USER_UPDATED` | Alta y edición guardadas |
| `USER_ACTIVATED`, `USER_DEACTIVATED`, `ROLE_CHANGED` | Transiciones guardadas de estado y rol |
| `ACCESS_DENIED` | Rechazo de un guard de acceso, CSRF, QR restringido o revalidación administrativa rechazada por contraseña o límite |

Por defecto, `create_app()` guarda cada evento en la tabla SQLite `audit_events`. En una instalación existente, ejecuta `.venv\Scripts\python.exe -m flask --app app init-db` y reinicia el servidor para cargar el receptor. La tabla conserva el ID y el nombre del usuario en el momento de la operación y la fecha en UTC. Las pruebas pueden inyectar otro receptor. Si SQLite rechaza la escritura, se registra el fallo del receptor en el log de Flask. La operación original permanece confirmada y el evento no se reintenta automáticamente.

**Integración para Moises y Ricardo.** Importa `Action`, `Result` y `emit` de `app.auth.audit`. Usa la identidad obtenida con `get_identity()` y un recurso como `documents/42`. Emite una sola vez por operación, después de cerrar la transacción documental. Para una descarga autorizada, registra el evento al preparar correctamente la respuesta. Para una denegación por documento o departamento, emite el evento antes de devolver el 403. Los rechazos del decorador de rol ya generan su propio evento.

```python
# Tras guardar una carga. Para descarga o firma usa DOCUMENT_DOWNLOAD o DOCUMENT_SIGN.
emit(Action.DOCUMENT_UPLOAD, f"documents/{document.id}", actor=actor)

# En la rama que deniega acceso a un documento.
emit(Action.ACCESS_DENIED, f"documents/{document.id}", actor=actor, result=Result.FAILURE)
```

El recurso debe ser un identificador interno. Los eventos excluyen contenido documental, contraseñas, códigos TOTP, claves y cookies.

## Rutas

| Método y ruta | Requisito |
|---|---|
| `GET /` | MFA completo y sesión activa |
| `GET, POST /auth/login` | Acceso público al formulario. POST protegido por CSRF |
| `GET, POST /auth/mfa/setup` | Desafío vigente de vinculación |
| `GET /auth/mfa/qr` | Desafío vigente de vinculación aún sin confirmar |
| `GET, POST /auth/mfa/verify` | Desafío vigente para cuenta con autenticador |
| `GET, POST /auth/password/renew` | Desafío vigente con MFA comprobado y contraseña temporal pendiente |
| `POST /auth/logout` | CSRF. Revoca la sesión o cancela el desafío actual |
| `GET /admin/users` | Administrador con MFA completo |
| `GET, POST /admin/users/new` | Administrador con MFA completo |
| `GET /admin/users/<user_id>` | Administrador con MFA completo |
| `GET, POST /admin/users/<user_id>/edit` | Administrador con MFA completo. POST exige la versión del perfil abierta en el formulario |
| `GET, POST /admin/users/<user_id>/reset-password` | Administrador con MFA completo. POST exige versión vigente, contraseña del administrador y TOTP nuevo |
| `GET, POST /admin/users/<user_id>/reset-mfa` | Administrador con MFA completo. POST exige versión vigente, contraseña del administrador y TOTP nuevo |

Los POST de la aplicación requieren CSRF. Para TLS, acuerda con la Persona 4 el dominio y el proxy de confianza, conserva `SECUREDOCS_SECURE_COOKIE=1` y expón solamente el ingreso HTTPS al navegador. Flask-WTF valida el origen de la cabecera `Referer` en solicitudes HTTPS. El proxy debe conservar la información del host público y comunicar el esquema mediante una configuración de confianza. La política `Referrer-Policy: same-origin` conserva la cabecera en los formularios del mismo sitio.
