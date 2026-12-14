# Rediseño de SecureDocs Lite

## Diagnóstico inicial

La rama `feature/frontend-redesign` partió del commit integrado `7d3adf6`, con el directorio de trabajo limpio. La aplicación tenía una barra superior común, un inicio centrado en la cuenta, tablas básicas y formularios con poca diferenciación entre secciones. El detalle documental reunía metadatos, firma, permisos y verificación en una sola tarjeta. La auditoría mostraba los códigos técnicos y permitía paginar el historial.

El inventario cubrió las 17 plantillas originales de Jinja2, el CSS propio, Bootstrap instalado localmente y las rutas de autenticación, administración, documentos, claves y auditoría. Se revisaron los formularios WTForms, los campos de versión del perfil, la validación CSRF y los permisos comprobados por el servidor. Flask, SQLAlchemy y SQLite siguen dentro del monolito modular.

## Identidad y pantallas

La interfaz usa azul marino `#0F172A`, azul de acción `#2563EB`, fondos `#F1F5F9` y superficies blancas. Un escudo con un documento identifica a la aplicación. La tipografía de sistema evita descargas externas. Los estados de seguridad se identifican mediante texto e iconos, con colores de apoyo. Los recursos propios y Bootstrap se sirven desde `/static`.

| Pantalla | Cambios |
|---|---|
| Acceso | Inicio de sesión, vinculación con QR, verificación y rechazo TOTP, renovación obligatoria y mensajes de error. |
| Inicio y cuenta | Paneles por rol, menú con sección activa, barra de perfil, indicadores autorizados y sección «Mi cuenta». |
| Usuarios | Directorio con búsqueda, ficha, creación y edición de perfiles, estado, rol, departamento y restablecimientos. |
| Documentos | Tabla con clasificación, firma registrada y cifrado. Carga con formatos y tamaño máximo obtenidos de la configuración. |
| Detalle | Información general, huella copiable, firmas registradas, asignación, permisos explícitos y verificación. |
| Claves RSA | Estado, identificador, fecha, huella pública, descarga del PEM público y confirmación de rotación. |
| Auditoría | Indicadores, filtros por usuario, acción, resultado y fecha UTC, etiquetas en español, códigos técnicos y paginación. |

El layout autenticado usa un menú lateral en escritorio y un menú desplegable en pantallas menores, con foco visible, acceso al contenido por teclado y regiones de desplazamiento para tablas. Las plantillas `base.html`, `_ui.html`, `auth/_access.html` y `auth/_fields.html` reúnen los componentes reutilizables. `interface.js` añade búsqueda local, confirmaciones, copiado de la huella y control del menú. El servidor sigue validando las operaciones y procesando los formularios.

## Navegación y alcance por rol

| Rol | Inicio | Accesos |
|---|---|---|
| Administrador | Número de cuentas activas, inactivas, por rol y con MFA. Resumen y actividad reciente de auditoría a partir de los registros disponibles. | Usuarios, creación de usuarios, auditoría, documentos con permiso explícito y cuenta. El inicio omite estadísticas y metadatos documentales. |
| Empleado | Documentos propios accesibles, documentos de otros usuarios con permiso explícito, documentos accesibles asignados que carecen de firma y documentos accesibles con firmas registradas. | Carga y listado autorizado. Desde los documentos que puede administrar, asignación de gerente y concesión o revocación de lectura. |
| Gerente | Documentos autorizados asignados a su cuenta, con o sin una firma suya, además de documentos recientes accesibles y estado de la propia clave. | Listado con vista «Asignados a mí», gestión RSA y firma desde el detalle de un documento asignado. |

Cada perfil puede consultar y descargar los documentos que autorice la política vigente. Una firma registrada y una firma válida son estados distintos. La validez de la firma, la integridad del almacenamiento y la coincidencia de una copia local proceden del resultado de la verificación ejecutada por el servidor.

## Cambios de backend

- `app/dashboard.py` prepara el contexto de la ruta `/`. Para administración consulta cuentas y proyecciones de auditoría sin identificadores de recursos documentales. Para los demás perfiles delega en `app/crypto/presentation.py`.
- Las consultas de listado e indicadores documentales aplican `readable_by`. La pestaña de asignaciones agrega otro filtro para gerentes. El detalle resuelve nombres y metadatos públicos de firmas después de autorizar el documento. La pantalla de claves consulta únicamente metadatos de la cuenta autenticada.
- `app/audit.py` conserva la ruta administrativa y la persistencia existente. Los filtros y sus contadores usan la misma selección de registros. La interfaz indica que un fallo de almacenamiento puede dejar eventos fuera del historial. La auditoría sirve sus recursos con una política CSP de mismo origen.
- Los formularios reutilizan la traducción al español incluida con WTForms y conservan los validadores y CSRF de Flask-WTF. Los formularios de contraseña y TOTP conservan sus comprobaciones y límites.

Se conservaron las rutas y los métodos HTTP, las tablas y los contratos de integración. El backend mantiene MFA TOTP, sesiones verificadas y revocación, protección del último administrador activo, RBAC y ABAC, validaciones de carga, cifrado AES-256-GCM, integridad SHA-256, firma RSA-PSS y verificación histórica, cookies seguras, HTTPS y auditoría. Jinja2 escapa los datos de perfil y documentos. La interfaz de claves presenta la huella y la descarga de la clave pública.

## Pruebas y validación visual

| Verificación | Resultado |
|---|---|
| Línea base en `7d3adf6` | 144 pruebas aprobadas |
| Suite con el rediseño | 151 pruebas aprobadas |
| Casos nuevos | 7 casos para paneles por rol, restricciones en indicadores, revocación, filtrado y paginación de auditoría, escape de datos, cierre con CSRF y estados de autenticación parcial |
| Validación en Chromium | TLS 1.3, los tres perfiles, acceso y MFA, paneles y formularios principales, búsqueda, verificación, copiado y navegación por teclado |
| Anchuras revisadas | 320, 390, 768, 1024 y 1440 px, con desplazamiento local en las tablas que lo requieren |

Se ajustaron dos pruebas de auditoría para leer los cinco campos de la misma fila con el nuevo marcado y reconocer la etiqueta «Denegada». Ambas siguen comprobando los eventos, sus actores, sus recursos y sus resultados. La prueba de autenticación conserva además la comprobación de la fecha y hora UTC.

La revisión visual usó una base SQLite aislada y cuentas de demostración. Las capturas proceden de operaciones reales de esa instancia. Se ocultó el QR de vinculación en la evidencia. La base local del proyecto no se utilizó en la demostración.

## Ejecución en Windows

Sigue la [puesta en marcha del repositorio](../../README.md#puesta-en-marcha-local) para instalar dependencias, configurar las claves y crear el administrador si corresponde. Con el certificado local preparado según la [guía HTTPS](../../README.md#https-local-para-el-parcial), ejecuta el siguiente bloque.

```powershell
$env:SECUREDOCS_SECURE_COOKIE = '1'
.\.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1 --port 16443 --cert instance/tls/localhost.pem --key instance/tls/localhost.key
```

Abre `https://localhost:16443/`. Usa un nombre de base distinto mediante `SECUREDOCS_DATABASE` e inicialízala con `flask init-db` si quieres repetir la demostración de forma aislada. El siguiente bloque ejecuta las pruebas con un directorio temporal exclusivo.

```powershell
New-Item -ItemType Directory -Force -Path instance | Out-Null
$testTemp = Join-Path $PWD ('instance/pytest-frontend-' + [guid]::NewGuid().ToString('N'))
.\.venv\Scripts\python.exe -m pytest tests -v -p no:cacheprovider --basetemp $testTemp
```

La ruta temporal exclusiva evita el error de acceso reportado por Windows al crear el directorio predeterminado de pytest.

## Archivos de la entrega

- **Nuevos.** `app/dashboard.py`, `app/crypto/presentation.py`, `app/static/favicon.svg`, `app/static/icons.svg`, `app/static/interface.js`, `app/templates/_ui.html`, `app/templates/auth/_access.html`, `tests/crypto/test_frontend.py`, este documento y 21 capturas en `docs/frontend/evidencias/`.
- **Modificados en la aplicación.** `app/__init__.py`, `app/audit.py`, `app/auth/forms.py`, `app/crypto/forms.py`, `app/crypto/routes.py`, `app/extensions.py` y `app/static/auth.css`.
- **Plantillas modificadas.** En `app/templates/`, `base.html` y `audit/index.html`. En `app/templates/auth/`, `_fields.html`, `error.html`, `home.html`, `login.html`, `mfa.html`, `renew.html`, `reset.html`, `user_detail.html`, `user_form.html` y `users.html`. En `app/templates/crypto/`, `detail.html`, `index.html`, `keys.html`, `upload.html` y `verification.html`.
- **Pruebas y documentación modificadas.** `tests/auth/helpers.py`, `tests/auth/test_audit_view.py`, `tests/crypto/test_workflow.py` y `README.md`.

## Capturas para el informe y la presentación

| Sección que conviene actualizar | Evidencias |
|---|---|
| RF01–RF02 · Acceso y MFA | [Inicio](evidencias/01-inicio-sesion.png), [vinculación con QR oculto](evidencias/02-mfa-vinculacion.png), [verificación TOTP](evidencias/03-mfa-verificacion.png), [rechazo](evidencias/04-mfa-rechazo.png) y [renovación](evidencias/05-renovacion-contrasena.png). |
| RF03 · Administración | [Panel](evidencias/06-panel-administrador.png), [directorio](evidencias/07-gestion-usuarios.png), [creación](evidencias/17-crear-usuario.png), [perfil](evidencias/18-perfil-usuario.png), [edición](evidencias/19-editar-usuario.png) y [restablecimiento MFA](evidencias/20-restablecer-mfa.png). |
| RF04–RF06 y RF08 · Flujo documental | [Empleado](evidencias/09-panel-empleado.png), [adaptación móvil](evidencias/10-panel-empleado-movil.png), [listado](evidencias/11-listado-documental.png), [carga](evidencias/12-carga-documental.png), [protección y permisos](evidencias/13-detalle-documental.png) y [verificación](evidencias/14-verificacion-documental.png). |
| RF07 · Firma digital | [Gerente](evidencias/15-panel-gerente.png), [claves RSA](evidencias/16-claves-rsa.png) y [acción de firma autorizada](evidencias/21-firma-autorizada.png). |
| RF09–RF10 · HTTPS y auditoría | [Historial y filtros](evidencias/08-auditoria.png). Usa la [evidencia técnica P10](../https/P10.md) para explicar la negociación TLS y las capturas visuales para mostrar la interfaz. |

En la presentación, muestra primero los tres inicios por rol y continúa con la secuencia carga → asignación → firma → verificación. Usa el listado de auditoría para ilustrar «Éxito», «Denegada» y «Fallo». En el informe, acompaña las nuevas capturas con las pruebas de autorización y las verificaciones criptográficas existentes.

## Límites de la revisión

- La búsqueda de documentos opera sobre los 100 registros autorizados más recientes del listado. El panel muestra hasta cinco recientes, mientras que sus indicadores cuentan el alcance autorizado completo.
- El historial y sus indicadores se calculan a partir de los eventos disponibles en SQLite. La comprobación visual y de teclado se realizó en Chromium en Windows. Queda pendiente la revisión con lectores de pantalla y otros motores.
