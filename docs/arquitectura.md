# Arquitectura de SecureDocs Lite

La demostración se ejecuta en una computadora. Integra el trabajo de Martín (autenticación y usuarios), Moisés (documentos y autorización), Ricardo (criptografía y firma) y Ariel (HTTPS y auditoría). La incorporación documental se revisa en `feature/documents-authz`, basada en `integracion/criptografia-auditoria` (`ab4812c`).

```mermaid
flowchart TD
    Browser["Navegador"]
    Browser -->|"HTTPS · localhost:5443"| Web
    subgraph Flask["Aplicación Flask"]
        Web["Rutas y formularios"]
        Auth["Inicio de sesión, MFA y control de roles"]
        Sink["Registro de eventos"]
        View["Consulta de auditoría"]
        Web --> Auth
        Auth -->|"sesión válida con rol ADMIN"| View
        Auth -->|"inicio de sesión o acceso denegado"| Sink
    end
    DB[("SQLite · securedocs.sqlite3")]
    Auth -->|"usuarios, desafíos y sesiones"| DB
    Sink -->|"inserta en audit_events"| DB
    View -->|"lee audit_events"| DB
    subgraph Documents["Gestión documental integrada"]
        Docs["Gestión documental y permisos por departamento"]
        Crypto["Cifrado, hash y firma digital"]
        Docs --> Crypto
    end
    Auth -->|"identidad y rol"| Docs
    Docs -->|"cargas, descargas y denegaciones"| Sink
    Crypto -->|"firma confirmada"| Sink
    Docs -->|"concesiones explícitas de lectura"| DB
    Crypto -->|"documentos cifrados, claves protegidas y firmas"| DB
```

**Cómo seguir una operación en la defensa.** Un empleado entra con contraseña y TOTP. Flask emite `LOGIN_SUCCESS` y el receptor añade una fila a `audit_events`. Si ese empleado intenta abrir la lista de usuarios, el control de rol devuelve 403 y emite `ACCESS_DENIED`. Un administrador puede ver las dos filas en `/admin/audit`. [Demostración P11](audit/P11.md)

**Dónde observar HTTPS.** OpenSSL genera el certificado y la clave que Flask carga desde `instance/tls`. Wireshark observa la conexión entre navegador y servidor en la interfaz de bucle local. [Demostración P10](https/P10.md)

El [modelo de datos de autenticación](auth/diagrams.md) detalla usuarios, sesiones y desafíos. La [matriz documental](documents/persona2.md) define propiedad, departamento, concesiones de lectura y asignación del gerente firmante. La tabla de auditoría conserva la fecha UTC, la acción, el recurso, el resultado y, cuando la identidad está verificada, el ID y el nombre del usuario en el momento del evento.

Los archivos se reciben y recuperan en memoria y se almacenan cifrados con AES-256-GCM; los metadatos son visibles en SQLite. La clave maestra permanece fuera de la base y del repositorio. La tabla nueva `document_read_grants` se crea con `init-db` sin modificar el sobre de los documentos existentes.

La escritura de auditoría ocurre después de la operación documental y no es atómica con ella: si falla el receptor puede faltar el evento aunque la operación se complete. El [informe de integración](integracion/estado.md) documenta esta limitación, la prueba de actualización y las evidencias actuales. La captura P10 de Ariel se conserva; no se presenta la comprobación HTTPS de esta integración como una captura Wireshark nueva.
