# Diagramas de autenticación y gestión de usuarios

Los cuatro diagramas se editan en Mermaid. Cada bloque puede importarse por separado en draw.io mediante **Arrange → Insert → Mermaid**. [Guía de importación de draw.io](https://www.drawio.com/docs/manual/mermaid/).

## Modelo de datos

```mermaid
erDiagram
    USERS ||--o{ AUTH_CHALLENGES : verifica
    USERS ||--o{ AUTH_SESSIONS : inicia
    USERS {
        int id PK
        string username UK
        string email UK
        string password_hash
        string role
        string department
        blob totp_secret_encrypted
        boolean mfa_enabled
        bigint last_totp_step
        boolean is_active
        boolean password_change_required
        int auth_version
        bigint created_at
        bigint updated_at
    }
    AUTH_CHALLENGES {
        string token_hash PK
        int user_id FK
        int auth_version
        bigint expires_at
        blob enrollment_secret "Cifrado"
        boolean mfa_verified
    }
    AUTH_SESSIONS {
        string token_hash PK
        int user_id FK
        int auth_version
        bigint expires_at
    }
    AUTH_ATTEMPT_BUCKETS {
        string key PK "HMAC"
        bigint expires_at
        int count
    }
```

## Secuencia de inicio de sesión y MFA

```mermaid
sequenceDiagram
    actor U as Usuario
    participant A as Autenticador
    participant F as Flask
    participant D as SQLite
    participant E as Receptor de auditoría

    U->>F: POST usuario, contraseña y CSRF
    F->>D: Reservar intento y cargar cuenta
    alt Límite o credenciales rechazadas
        F-->>E: LOGIN_FAILED
        F-->>U: Fallo genérico o límite
    else Contraseña verificada
        F->>D: Crear desafío cifrado si hay vinculación
        F-->>U: Cookie pendiente y redirección a MFA
        opt Primera vinculación o después de restablecer MFA
            U->>F: GET QR con desafío vigente
            F->>D: Consultar desafío y versión
            F-->>U: PNG generado en memoria
            U->>A: Escanear QR
        end
        A-->>U: Generar código de seis dígitos
        U->>F: POST código y CSRF
        F->>D: Validar desafío y consumir paso TOTP de forma atómica
        alt Código inválido, vencido o reutilizado
            F-->>E: MFA_FAILED
            F-->>U: Acceso rechazado
        else MFA verificado
            opt Vinculación inicial
                F-->>E: MFA_ENABLED
            end
            F-->>E: MFA_SUCCESS
            opt Contraseña temporal
                F-->>U: Pedir nueva contraseña
                U->>F: POST nueva contraseña y CSRF
                F->>D: Actualizar hash y conceder sesión
            end
            F-->>E: LOGIN_SUCCESS
            F-->>U: Cookie renovada y redirección a Mi cuenta
        end
    end
```

## Flujo de autenticación

```mermaid
flowchart TD
    Start["Ingresar usuario y contraseña"] --> Check{"¿Cuenta activa, contraseña válida y cuota disponible?"}
    Check -- No --> Deny["Responder con fallo genérico o espera"]
    Check -- Sí --> Pending["Crear desafío de cinco minutos"]
    Pending --> Enrolled{"¿MFA configurado?"}
    Enrolled -- No --> Setup["Mostrar QR autorizado"]
    Enrolled -- Sí --> Ask["Solicitar TOTP"]
    Setup --> Ask
    Ask --> Valid{"¿Desafío vigente, cuota y paso TOTP nuevo?"}
    Valid -- No --> Rejected["Rechazar y conservar acceso bloqueado"]
    Valid -- Sí --> Temp{"¿Contraseña temporal?"}
    Temp -- Sí --> Renew["Validar nueva contraseña dentro del desafío"]
    Temp -- No --> Session["Emitir sesión de ocho horas"]
    Renew --> Session
    Session --> Private["Permitir acceso a rutas privadas"]
    Private --> IsAdmin{"¿Rol ADMIN?"}
    IsAdmin -- Sí --> Users["Permitir administración de usuarios"]
    IsAdmin -- No --> Forbidden["Denegar administración"]
```

## Componentes del módulo

```mermaid
flowchart LR
    Browser["Navegador y aplicación TOTP"]
    Gateway["Flask create_app"]
    Templates["Jinja, CSS y Bootstrap"]
    Auth["Blueprint auth"]
    Admin["Blueprint users"]
    Forms["WTForms y CSRFProtect"]
    Guards["Flask-Login y decoradores"]
    Logic["Servicios de autenticación y usuarios"]
    Security["Werkzeug scrypt, PyOTP y Fernet"]
    Data["SQLAlchemy y SQLite"]
    Audit["Callable de auditoría opcional"]
    Other["Módulos documentales y criptográficos"]

    Browser --> Gateway
    Gateway --> Auth
    Gateway --> Admin
    Auth --> Forms
    Admin --> Forms
    Auth --> Templates
    Admin --> Templates
    Admin --> Guards
    Auth --> Logic
    Admin --> Logic
    Logic --> Security
    Logic --> Data
    Guards --> Data
    Auth --> Audit
    Admin --> Audit
    Guards --> Audit
    Other --> Guards
```
