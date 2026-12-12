# Arquitectura de SecureDocs Lite

La demostración se ejecuta en una computadora. El navegador se comunica por HTTPS con Flask, que valida la identidad, comprueba los permisos y accede a una base SQLite. Las flechas continuas muestran los componentes conectados en la rama de HTTPS y auditoría. Las discontinuas indican integraciones pendientes.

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
    subgraph Pending["Pendiente de integración"]
        Docs["Gestión documental y permisos por departamento"]
        Crypto["Cifrado, hash y firma digital"]
        Docs -.-> Crypto
    end
    Auth -.->|"identidad y rol"| Docs
    Docs -.->|"cargas, descargas y denegaciones"| Sink
    Crypto -.->|"firma confirmada"| Sink
```

**Cómo seguir una operación en la defensa.** Un empleado entra con contraseña y TOTP. Flask emite `LOGIN_SUCCESS` y el receptor añade una fila a `audit_events`. Si ese empleado intenta abrir la lista de usuarios, el control de rol devuelve 403 y emite `ACCESS_DENIED`. Un administrador puede ver las dos filas en `/admin/audit`. [Demostración P11](audit/P11.md)

**Dónde observar HTTPS.** OpenSSL genera el certificado y la clave que Flask carga desde `instance/tls`. Wireshark observa la conexión entre navegador y servidor en la interfaz de bucle local. [Demostración P10](https/P10.md)

El [modelo de datos de autenticación](auth/diagrams.md) detalla usuarios, sesiones y desafíos. La tabla de auditoría conserva la fecha UTC, la acción, el recurso, el resultado y, cuando la identidad está verificada, el ID y el nombre del usuario en el momento del evento. Los módulos pendientes pueden usar el [contrato de integración](auth/integration.md) para registrar sus operaciones.
