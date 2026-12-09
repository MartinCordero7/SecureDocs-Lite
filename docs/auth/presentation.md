# SecureDocs Lite · Exposición individual

## Diapositiva 1 · Portada

- **SecureDocs Lite**
- Seguridad Informática
- Autenticación, MFA y administración de usuarios
- Institución, curso, período e integrantes por confirmar

## Diapositiva 2 · Planteamiento, objetivos y alcance

- **Problema:** una credencial comprometida o una cuenta con permisos indebidos puede exponer documentos.
- **Propósito:** proteger la gestión documental e identificar a cada actor antes de evaluar el acceso a recursos.
- **Objetivo del módulo:** comprobar contraseña y TOTP, administrar cuentas y entregar al backend un ID, un rol y un departamento verificables.
- **Controles principales:** scrypt, MFA obligatorio, CSRF, límites de intentos y revocación de sesiones.

## Diapositiva 3 · Autenticación y gestión de usuarios

- **Arquitectura:** aplicación Flask con blueprints `auth` y `users`, Flask-Login, ORM y SQLite.
- **Modelo:** usuario y correo únicos, rol, departamento, estado activo, hash de contraseña y MFA protegido.
- **Administración:** alta, consulta, edición, desactivación y restablecimiento de credenciales. El sistema conserva al menos un administrador activo.
- **Sesiones:** desafío de cinco minutos y sesión completa de ocho horas. La revocación se comprueba en el servidor.

## Diapositiva 4 · MFA y evidencias

- El autenticador genera seis dígitos cada 30 segundos. El servidor acepta el paso actual o el anterior y consume cada intervalo una sola vez.
- Secuencia visible: contraseña → vinculación o comprobación TOTP → sesión completa.
- **P01:** contraseña válida lleva a MFA y mantiene bloqueada la ruta privada.
- **P02:** contraseña incorrecta devuelve HTTP 401.
- **P03:** TOTP incorrecto devuelve HTTP 401 y mantiene el acceso bloqueado.
- Evidencia automatizada: 40 pruebas aprobadas. La guía indica cómo obtener las capturas manuales para la exposición. [Resultados y evidencias](test-results.md).

## Guion breve

1. **Portada · 15 s.** “SecureDocs Lite es nuestro proyecto de Seguridad Informática. Mi parte establece quién opera en el sistema y administra las cuentas.”
2. **Problema y objetivo · 35 s.** “Si la contraseña se filtra, el acceso debe seguir bloqueado. Por eso exigimos TOTP y entregamos la identidad comprobada a los módulos que autorizan documentos y operaciones de firma.”
3. **Autenticación y usuarios · 55 s.** “Werkzeug verifica la contraseña con scrypt. Flask-Login solo carga al usuario después de que la sesión completa exista en la base de datos. Un administrador verificado puede cambiar roles y departamentos, y el servidor revoca sesiones cuando cambia una cuenta.”
4. **MFA y evidencia · 60 s.** “Para vincular se muestra un QR de acceso restringido. El servidor acepta el paso actual o el anterior y guarda el último paso consumido. En P01 la contraseña válida conduce a MFA. P02 y P03 comprueban que las credenciales o códigos erróneos mantienen bloqueado el acceso.”

## Preguntas probables

| Pregunta | Respuesta fundamentada |
|---|---|
| ¿Por qué scrypt? | Aumenta el costo computacional y de memoria de probar contraseñas. Werkzeug deriva el hash con sal y lo verifica al ingresar. |
| ¿Cómo se impide entrar al panel antes de MFA? | El estado pendiente referencia `auth_challenges`. El cargador de Flask-Login exige un registro vigente en `auth_sessions`, emitido al completar el flujo. |
| ¿Cómo se protege el secreto TOTP? | Fernet cifra y autentica el secreto en almacenamiento. La clave se configura externamente y el QR se genera en memoria dentro de un desafío autorizado. |
| ¿Por qué aceptar el paso anterior? | Si el paso cambia mientras se escribe el código, el inmediatamente anterior permite un margen de 30 segundos. Se acepta solo si es posterior al último consumido. |
| ¿Qué ocurre si llegan dos POST con el mismo código? | SQLite obtiene el bloqueo de escritura antes de leer el último paso. Al confirmar el primero, el segundo ve el paso consumido y se rechaza. |
| ¿Puede el cliente elegir su rol o departamento? | Los guarda el administrador. El backend vuelve a cargar los valores desde SQLite para armar la identidad. |
| ¿Cómo se protege al último administrador? | El servicio comprueba si existe otro administrador activo dentro de la misma transacción que aplica el cambio de rol o estado. |
| ¿Cómo se revoca una cookie copiada? | El cierre elimina la autorización de servidor. La cookie antigua deja de resolver una sesión aunque su firma siga siendo válida. |
| ¿Cómo se recupera un autenticador perdido? | Un administrador verificado confirma su contraseña y un TOTP nuevo, asigna una temporal y revoca sesiones. El usuario recibe la temporal por un canal verificado y vincula su nuevo autenticador. |
| ¿La auditoría ya cumple RF10? | Los eventos se verificaron con un receptor en memoria. RF10 depende de la persistencia y consulta a cargo de la Persona 4. |

## Demostración en vivo

1. Usa una instancia local aislada y una base ficticia. Prepara un administrador con MFA confirmado y un perfil empleado. Crea una cuenta ficticia adicional para la primera vinculación.
2. Abre el formulario de inicio de sesión. Envía una contraseña incorrecta y señala el mensaje genérico. Envía la correcta y muestra el formulario de TOTP.
3. En esa misma sesión pendiente, visita `/admin/users` en otra pestaña. Muestra la redirección al acceso y vuelve a la pestaña de TOTP.
4. Introduce un código cualquiera de seis dígitos que difiera del vigente y del anterior. Muestra el rechazo y luego introduce un código vigente fuera de la vista del público.
5. Muestra «Mi cuenta» y el panel de usuarios. Crea o edita una cuenta ficticia y asigna departamento y rol.
6. Desde otro perfil del navegador, ingresa como empleado y visita `/admin/users`. Muestra el HTTP 403.
7. Para ilustrar la vinculación, abre el flujo de la cuenta ficticia con la proyección en pausa mientras el QR está visible. Vuelve a compartir al confirmar el código y pasar a la pantalla siguiente.
8. Cierra sesión y vuelve a abrir una ruta protegida. Usa la [matriz de pruebas](test-results.md) para mostrar la aceptación y rechazo calculados automáticamente.
