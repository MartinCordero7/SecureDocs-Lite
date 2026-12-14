# SecureDocs Lite | Gestión documental y autorización (Persona 2)

El trabajo de este módulo fue entregado por Moisés en un ZIP. Ricardo lo incorporó sobre `integracion/criptografia-auditoria` (`ab4812c`) en la rama `feature/documents-authz`, conservando la configuración HTTPS y las pruebas actuales del equipo. La [validación de integración](../integracion/estado.md) distingue esta ejecución de las evidencias originales recibidas.

## Alcance y matriz
Fuente de requisitos: enunciado oficial *Proyecto Parcial Integrador: SecureDocs Lite*, páginas 2–4. Los formatos, el límite y quién gestiona las concesiones son decisiones locales de diseño.

| Operación | Empleado | Gerente | Administrador |
|---|---|---|---|
| Cargar | Sí, con sesión MFA | No | No |
| Listar, consultar, descargar y verificar | Propio y del mismo departamento, o con permiso explícito | Si está asignado a firmar o tiene permiso explícito | Solo con permiso explícito; su rol no concede acceso al documento |
| Conceder/revocar lectura, asignar o reasignar al gerente firmante | Solo propietario que conserva el departamento del documento | No | No |
| Firmar | No | Solo el gerente asignado, con clave RSA activa | No |
| Administrar usuarios/roles y consultar auditoría | No | No | Sí (controles existentes) |

ABAC: se compara el departamento de la cuenta activa con el departamento registrado al cargar. La coincidencia por sí sola no basta: debe existir propiedad. El permiso explícito individual es la excepción entre departamentos. La asignación a un gerente y su permiso explícito de lectura son vías distintas; revocar una concesión de lectura no revoca una asignación vigente. Ni la lectura ni el departamento otorgan firma, administración de concesiones o delegación. Se deniega por defecto; para un UUID válido se devuelve 403 tanto si no existe como si no está autorizado.

## Modelo de datos y diseño

```mermaid
erDiagram
  USERS ||--o{ CRYPTO_DOCUMENTS : "owner_id"
  USERS o|--o{ CRYPTO_DOCUMENTS : "assigned_signer_id"
  CRYPTO_DOCUMENTS ||--o{ DOCUMENT_READ_GRANTS : "document_id"
  USERS ||--o{ DOCUMENT_READ_GRANTS : "user_id"
  USERS ||--o{ DOCUMENT_READ_GRANTS : "granted_by_id"
  CRYPTO_DOCUMENTS ||--o{ CRYPTO_SIGNATURES : "document_id"
  USERS ||--o{ CRYPTO_SIGNING_KEYS : "user_id"
  CRYPTO_SIGNING_KEYS ||--o{ CRYPTO_SIGNATURES : "key_id"
```

- `ProtectedDocument` conserva UUID, propietario, departamento, clasificación, nombre seguro, tamaño, fecha, SHA-256 y sobre AES-256-GCM. Su asignación de firma ya existía y se reutiliza. No se modificó el formato autenticado del sobre.
- `DocumentReadGrant` contiene `(document_id, user_id)` como PK, otorgante y fecha. Una cuenta inactiva no puede usar la aplicación; se puede revocar su concesión desde el propietario. Repetir el otorgamiento no duplica filas. No se añadió jerarquía ni permisos por grupos.
- Un predicado SQL en el backend filtra listado y búsqueda por ID. Carga, asignación, concesión/revocación, descarga, firma y verificación revalidan la identidad y condiciones pertinentes antes de operar dentro de la transacción. La UI adapta controles, pero no autoriza solicitudes. No hay una ruta estática para el contenido de SQLite y el listado solo consulta metadatos.
- Los eventos usan el receptor persistente existente: listado, consulta, carga, descarga, firma, verificación, concesión, revocación y rechazos. El registro contiene actor si se conoce, recurso, UTC y resultado, sin contenido del archivo ni secretos. Auditoría y documento no se confirman en la misma transacción.
- Se usan únicamente TXT UTF-8 y PDF ficticios según la [política provisional](upload-policy.md#configuración). El PDF solo se valida estructuralmente y se descarga como adjunto. No hay antivirus, vistas previas ni autorización por nivel de clasificación. La app no guarda el archivo en claro; los metadatos sí son visibles en SQLite. No se probó infraestructura de producción ni se generó una nueva captura P10 para esta entrega.

## Ejecutar y demostrar

1. Instala Python 3.13, crea el entorno virtual e instala los requisitos con hashes según el [README](../../README.md#puesta-en-marcha-local).
2. Prepara las claves independientes en `.env` según el README. No copies el archivo ni sus valores a Git. Ejecuta `python scripts/configure_crypto.py` y luego `python -m flask --app app init-db` para crear las tablas que falten. Para el certificado de desarrollo, sigue [HTTPS local](../../README.md#https-local-para-el-parcial).
3. Ejecuta `python -m flask --app app create-admin` en una base nueva y vincula MFA. Crea usuarios ficticios: propietario y compañero en Operaciones, lector y gerente en Finanzas. No uses credenciales ni archivos reales.
4. **P04:** el propietario carga un TXT o PDF de prueba, revisa metadatos y lo descarga por la ruta autorizada. La prueba automatizada verifica que el archivo original no está en la columna cifrada y que la descarga coincide byte a byte.
5. **P08:** el administrador ve auditoría pero no el documento ajeno. El propietario no puede firmar. El gerente sin asignación recibe 403; tras asignarlo y activar su clave, puede firmar.
6. **P09:** el lector de Finanzas no ve el documento de Operaciones; el compañero del mismo departamento tampoco lo ve sin propiedad ni permiso. El propietario concede lectura al lector, verifica acceso y descarga, revoca y confirma nuevamente el 403 en la misma sesión.
7. Entra con el administrador a **Auditoría** y compara los eventos de éxito y rechazo. Desarrolla la demostración solo con datos ficticios.

Comandos (con el entorno virtual activo):
```sh
python -m pytest -v -p no:cacheprovider tests/crypto/test_persona2_acceptance.py
python -m pytest -q -p no:cacheprovider tests/crypto/test_document_audit.py
python -m pytest -q -p no:cacheprovider
```

### Matriz de resultados

| Prueba | Objetivo | Resultado observado |
|---|---|---|
| P04 | Cifrar al cargar y recuperar por vía autorizada | 302 al guardar; se verificó propietario, departamento y sobre cifrado; 200 y bytes idénticos al descargar |
| P08 | Denegar operaciones fuera del rol/documento | 403 en consultas directas del administrador sin concesión y firmas fuera de rol/asignación; firma autorizada con 302 |
| P09 | Aplicar departamento y excepción explícita | 403 antes del permiso, 200 al consultar/descargar tras concederlo y 403 tras revocarlo; pertenencia al mismo departamento no bastó |
| Auditoría integrada | Persistir permitidos y denegados | Eventos de ambos resultados persistieron después de crear una nueva instancia sobre la misma base |

Evidencia: [ejecución y parte de avance](evidence/validation.txt).

### Guía breve de defensa

- **Problema:** autenticar no equivale a poder leer cualquier documento. Demuestra P08 primero con el administrador, que puede ver auditoría pero no el contenido.
- **Solución:** explica la política común de backend y la excepción individual a ABAC. Muestra P09 con otorgamiento y revocación sin cerrar la sesión del lector.
- **Persistencia:** abre la explicación del modelo: un documento, una tabla de concesiones y la FK de firmante existente. No se reescribió la criptografía.
- **Evidencia:** presenta P04, los resultados de pytest y los eventos de auditoría. Aclara que el PDF no pasa por antivirus y que este módulo no acredita un nuevo P10.
