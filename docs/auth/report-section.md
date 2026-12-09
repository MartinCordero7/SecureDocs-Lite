# SecureDocs Lite · Borrador del informe técnico

**Asignatura:** Seguridad Informática

**Autores, institución, carrera y período:** por confirmar con el equipo.

## 1. Introducción

SecureDocs Lite es un proyecto académico de gestión documental segura. Este borrador presenta la implementación y las pruebas del módulo de autenticación, MFA TOTP y administración de usuarios. También define la identidad que consumirán los módulos documentales, criptográficos y de auditoría.

## 2. Planteamiento del problema

La administración de documentos requiere identificar a cada persona antes de concederle acceso y aplicar permisos según su función y contexto. Una contraseña comprometida, una sesión que permanece vigente después de una revocación o una asignación de roles manipulable pueden permitir accesos indebidos.

## 3. Objetivo general

Desarrollar un sistema de gestión documental que proteja el acceso y la integridad de los documentos mediante identidad verificada, autorización, criptografía, transporte seguro y auditoría. Esta entrega implementa la comprobación de identidad mediante dos factores y proporciona atributos de usuario confiables y revocables.

## 4. Objetivos específicos

- Verificar contraseñas con derivación scrypt y limitar los intentos por cuenta y origen.
- Exigir la vinculación y verificación de TOTP antes de otorgar acceso privado.
- Administrar cuentas y roles desde rutas que exigen MFA y permisos administrativos.
- Entregar identidad, decoradores y eventos de auditoría a los módulos del equipo.
- Validar el comportamiento mediante P01, P02, P03 y pruebas complementarias.

## 5. Alcance del proyecto

El proyecto general comprende gestión documental, control de acceso, protección criptográfica, transporte seguro y auditoría. La implementación descrita aquí cubre RF01–RF03 y sus contratos. Las secciones de los demás módulos se completarán con sus respectivas entregas.

## 6. Tecnologías utilizadas y justificación

Flask y sus blueprints permiten desarrollar el sistema como un monolito modular. Flask-Login carga la identidad mediante sesiones revocables. Flask-SQLAlchemy y SQLite proporcionan persistencia y transacciones con un despliegue sencillo. Flask-WTF protege formularios con CSRF, Werkzeug aporta scrypt y PyOTP implementa TOTP. Fernet protege el secreto del autenticador con una clave externa. El módulo utiliza Jinja y Bootstrap para la interfaz y pytest para las pruebas. [Implementación y dependencias](implementation.md).

## 7. Modelo de datos de usuarios

`users` contiene identificador, nombre y correo únicos, rol, departamento, estado, hash de contraseña, secreto TOTP cifrado, último paso TOTP aceptado, versión de autenticación y marcas de tiempo UTC. Los desafíos, sesiones y contadores residen en tablas auxiliares. La interfaz de identidad solo devuelve campos autorizados. [Modelo editable](diagrams.md#modelo-de-datos).

## 8. Autenticación y gestión de usuarios

La contraseña válida crea un desafío transitorio. Una sesión completa se concede al verificar TOTP y renovar la contraseña si era temporal. Las vistas administrativas exigen `ADMIN` y sesión completa. La actualización de atributos o credenciales revoca las sesiones de la cuenta. Los cambios de rol y estado se serializan para conservar al menos un administrador activo.

## 9. Autenticación multifactor TOTP

La vinculación se realiza con un QR de uso restringido generado en memoria. El autenticador y el servidor usan un secreto compartido y pasos de 30 segundos. El servidor admite el paso actual y el anterior para tolerar el cambio de intervalo. Cada paso aceptado se registra de forma transaccional para impedir su reutilización. [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html).

## 10. Controles de seguridad implementados

Scrypt con sal, cifrado autenticado Fernet, CSRF, límites persistentes, mensajes genéricos, expiración y revocación de autorizaciones, cookie con atributos de seguridad, roles controlados en servidor, consultas parametrizadas y listas de campos permitidos. El receptor configurable incluye eventos de acceso y administración con identificadores y resultados, sin material de autenticación.

## 11. Pruebas P01, P02 y P03

| ID | Validación | Resultado registrado |
|---|---|---|
| P01 | Contraseña correcta con MFA pendiente | Redirección a TOTP y ruta privada inaccesible |
| P02 | Contraseña incorrecta | HTTP 401 y sesión sin usuario autenticado |
| P03 | Código TOTP incorrecto | HTTP 401 y ruta privada inaccesible |

Los detalles, pasos, estado y pruebas automatizadas se registran en la [matriz de resultados](test-results.md).

## 12. Evidencias

Las pruebas se ejecutaron contra bases SQLite temporales y claves generadas en el momento. El reporte JUnit registra el resultado por caso. Para el informe final, las capturas manuales deberán usar cuentas ficticias y cubrir cualquier QR antes de tomar la imagen. La guía incluye el material que puede obtenerse sin mostrar hashes completos ni cargas cifradas. [Guía de evidencias](test-results.md#evidencias-visuales-manuales).

## 13. Dificultades y limitaciones

Los cambios simultáneos de rol y el consumo de TOTP requieren evitar condiciones de carrera. SQLite serializa las operaciones críticas mediante una transacción de escritura que empieza antes de consultar el estado. TOTP depende de la sincronización horaria. Quedan pendientes la verificación en el entorno HTTPS del equipo y la persistencia de auditoría. La pérdida del segundo factor del único administrador exige un procedimiento operativo de recuperación.

## 14. Conclusiones y recomendaciones

Las pruebas establecen que la contraseña únicamente habilita el desafío y que un segundo factor inválido mantiene bloqueadas las funciones privadas. El módulo ofrece atributos de perfil autenticados para que las políticas documentales decidan el acceso. Para la entrega del equipo, conviene verificar una operación documental con cada rol, comprobar la cadena de auditoría persistente y repetir las pruebas integradas mediante HTTPS.

## Consolidación de aportes

| Sección que se incorporará | Responsable | Insumo requerido y estado |
|---|---|---|
| Gestión documental | Persona 2 | Flujo de carga y consulta, restricciones y pruebas. Pendiente |
| RBAC y ABAC | Persona 2 | Políticas implementadas, relación con la identidad y evidencias. Pendiente |
| Cifrado AES-256-GCM | Persona 3 | Diseño, manejo de claves y resultado de pruebas. Pendiente |
| Integridad SHA-256 | Persona 3 | Verificación y resultado ante modificación de un documento. Pendiente |
| Firma digital RSA | Persona 3 | Firma, verificación y relación con el firmante. Pendiente |
| HTTPS y Wireshark | Persona 4 | Configuración del ingreso y evidencia de tráfico cifrado. Pendiente |
| Auditoría | Persona 4 | Adaptador conectado, persistencia, consulta y evidencia de RF10. Pendiente |
| Arquitectura general | Personas 1–4 | Diagrama final de módulos, almacenamiento e interfaces. Pendiente de integración |

### Matriz general P01–P11

Para P04–P11 incorpora los títulos, responsables y criterios del enunciado consolidado del equipo cuando estén confirmados.

| ID | Caso | Responsable | Resultado y evidencias |
|---|---|---|---|
| P01 | Credenciales válidas y MFA obligatorio | Persona 1 | Aprobada. Ver matriz del módulo |
| P02 | Contraseña incorrecta | Persona 1 | Aprobada. Ver matriz del módulo |
| P03 | TOTP incorrecto | Persona 1 | Aprobada. Ver matriz del módulo |
| P04 | Por consolidar | Por confirmar | Pendiente |
| P05 | Por consolidar | Por confirmar | Pendiente |
| P06 | Por consolidar | Por confirmar | Pendiente |
| P07 | Por consolidar | Por confirmar | Pendiente |
| P08 | Por consolidar | Por confirmar | Pendiente |
| P09 | Por consolidar | Por confirmar | Pendiente |
| P10 | Por consolidar | Por confirmar | Pendiente |
| P11 | Por consolidar | Por confirmar | Pendiente |
