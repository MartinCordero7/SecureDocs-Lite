# Integración del módulo criptográfico

## Arquitectura y responsabilidades

Separé mi implementación en rutas, servicios con autorización, primitivas criptográficas y persistencia. Reutilicé la identidad de la Persona 1 y dejé definidos los puntos que debo coordinar con las Personas 2 y 4.

```mermaid
flowchart LR
    Browser[Navegador: documentos y firmas] --> Auth[Persona 1: sesión y MFA]
    Auth --> Routes[Blueprint crypto con CSRF]
    Routes --> Service[Servicios con revalidación y permisos]
    Service --> Primitive[AES-GCM, SHA-256 y RSA-PSS]
    Service --> SQLite[(SQLite: tablas crypto_*)]
    Secret[Secreto externo: clave maestra] --> Primitive
    Routes --> Events[Contrato AuditEvent para Persona 4]
    Persona2[Gestión documental de Persona 2] -. integración acordada .-> Service
```

Registré `init_crypto(app)` después de `init_auth`. Configuré en la fábrica una clase Request para cargas criptográficas en memoria y apliqué su límite antes de CSRF. Añadí al menú el enlace `/crypto`. Modifiqué los archivos compartidos `app/__init__.py`, `app/auth/audit.py`, `app/templates/base.html`, `app/static/auth.css`, `.env.example` y README.

## Modelo de datos

```mermaid
erDiagram
    users ||--o{ crypto_documents : propietario
    users o|--o{ crypto_documents : gerente_asignado
    users ||--o{ crypto_signing_keys : titular
    users ||--o{ crypto_signatures : firmante
    crypto_documents ||--o{ crypto_signatures : contiene
    crypto_signing_keys ||--o{ crypto_signatures : verifica
    crypto_documents {
        string id PK
        int owner_id FK
        int assigned_signer_id FK
        string department
        string filename
        string classification
        int size
        string digest
        bytes nonce
        bytes ciphertext
        bytes wrap_nonce
        bytes wrapped_key
        int created_at
    }
    crypto_signing_keys {
        string id PK
        int user_id FK
        bytes public_key
        string fingerprint
        bytes private_nonce
        bytes private_ciphertext
        bool active
        int created_at
    }
    crypto_signatures {
        string id PK
        string document_id FK
        int signer_id FK
        string key_id FK
        string digest
        bytes signature
        int created_at
    }
```

Los UUID se generan en el backend; las claves privadas no tienen rutas de descarga. `flask init-db` importa los modelos y crea únicamente tablas faltantes. No elimina usuarios existentes. Si se cambia posteriormente el esquema de tablas ya creadas, hará falta una migración: `create_all()` no altera columnas existentes.

## Contrato para Persona 2

Organicé dos capas: en `primitives.py` implementé los formatos criptográficos, que **no conceden autorización**; en `services.py` implementé las operaciones autenticadas usando el puente documental. En los servicios resuelvo el actor y el firmante desde la sesión Flask vigente, sin aceptar una identidad arbitraria del cliente.

| Servicio | Entrada y salida |
|---|---|
| `upload_document(data, filename, classification)` | Bytes TXT; devuelve `ProtectedDocument` ya cifrado y persistido |
| `read_document(document_id)` | UUID; devuelve `(document, original_bytes)` después de permisos, AEAD y hash |
| `assign_signer(document_id, signer_id)` | Propietario empleado concede acceso explícito a un gerente activo |
| `rotate_key()` | Gerente actual; crea clave activa y retira la anterior |
| `sign_document(document_id)` | Gerente asignado actual; devuelve `DocumentSignature` persistida |
| `verify_document(document_id, candidate=None)` | Devuelve integridad, coincidencia de copia y resultados por firma |

Para utilizar inmediatamente esta persistencia, las vistas documentales pueden llamar a esos servicios dentro de una petición autenticada y dejar que finalicen su propia transacción. No deben envolverlos en una transacción externa ni pasar un `signer_id` del formulario a la firma.

Si la Persona 2 ya dispone de su propio modelo documental, se debe escoger **un único modelo de metadatos** antes de fusionar: mapear su UUID/ID a `ProtectedDocument` o adaptar `require_document`, `context` y las referencias de firma. Su política final reemplaza `may_read` y las reglas de asignación. Para soportar otros formatos se reemplaza la validación TXT de `upload_document` por su validación del backend; la capa criptográfica acepta bytes de cualquier tipo.

Mantener en esa adaptación: sesión revalidada, autorización antes del descifrado, rol gerente y asignación antes de firma, documentos inmutables, AAD reproducible y uso de la misma instancia `app.extensions.db`. Cambiar metadatos incluidos en AAD requiere descifrar y volver a cifrar bajo autorización; no basta un UPDATE. No construir una URL que sirva directamente el BLOB ni llamar a `recover` desde una ruta sin autorización.

| Operación del puente | Empleado propietario y mismo departamento | Gerente asignado | Administrador por rol |
|---|---|---|---|
| Cargar TXT | Sí | No | No |
| Listar, consultar, descargar y verificar | Sí | Sí, asignación explícita | No |
| Asignar gerente | Sí | No | No |
| Firmar | No | Sí | No |
| Generar/rotar clave propia | No | Sí | No |

El puente no implementa todavía autorizaciones explícitas entre empleados ni la matriz final completa de Persona 2. Sus comprobaciones de permisos constituyen pruebas de protección de este módulo, no sustituyen la aceptación grupal P08/P09.

## Contrato para Persona 4

Agregué a `app.auth.audit.Action` los valores `DOCUMENT_UPLOADED`, `DOCUMENT_DOWNLOADED`, `DOCUMENT_ASSIGNED`, `DOCUMENT_SIGNED`, `DOCUMENT_VERIFIED`, `DOCUMENT_INTEGRITY_FAILED` y `SIGNING_KEY_CREATED`. Conservé `ACCESS_DENIED` y la estructura de `AuditEvent`.

Las mutaciones emiten después del commit. `resource` usa `documents/<uuid>` o `signing-keys/<uuid>`; los rechazos identifican la ruta. `DOCUMENT_VERIFIED` lleva FAILURE si falla integridad, comparación o alguna firma. Un documento sin firmas puede tener integridad correcta: su pantalla no afirma que esté firmado. La descarga se registra cuando el servidor prepara una respuesta válida, sin afirmar recepción por el navegador.

La rama remota `feature/https-audit` usa `persist_event` compatible con estos valores de cadena. Al integrar, conservar su receptor por defecto y su blueprint de auditoría junto con `init_crypto`. Resolver también la navegación compartida y ejecutar ambas suites. En esta rama, P11 no acredita persistencia de auditoría: las evidencias usan un receptor en memoria.

## Rutas y estados

| Método/ruta | Uso |
|---|---|
| `GET /crypto` | Lista filtrada de documentos autorizados |
| `GET, POST /crypto/upload` | Carga de empleado |
| `GET /crypto/documents/<uuid>` | Metadatos y acciones del documento autorizado |
| `GET /crypto/documents/<uuid>/download` | Descifrado autorizado y descarga |
| `POST /crypto/documents/<uuid>/assign` | Asignación por propietario |
| `POST /crypto/documents/<uuid>/sign` | Firma por gerente asignado |
| `POST /crypto/documents/<uuid>/verify` | Integridad y firmas, con copia opcional |
| `GET, POST /crypto/keys` | Claves propias de gerente |
| `GET /crypto/keys/<uuid>/public.pem` | Clave pública propia |

Todos los POST requieren CSRF. Acceso sin sesión completa: redirección a login; documento inexistente o prohibido: 403 uniforme; alteración o firma duplicada: 409; entrada inválida: 422; petición excesiva: 413; secreto criptográfico ausente: 503. Verificar una copia alterada devuelve 200 con resultado inválido visible: la petición se procesó correctamente, pero no se validó su contenido.
