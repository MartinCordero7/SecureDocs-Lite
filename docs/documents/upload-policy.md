# SecureDocs Lite | Política de carga documental, fase 3

> Este documento conserva el alcance histórico validado en la fase 3. Los permisos se activaron después; consulta la [política vigente](persona2.md).

## Alcance
El enunciado oficial (págs. 2–4, RF04, RF05, RF08 y RF10) exige permitir la carga de archivos autorizados, conservar propietario, departamento y clasificación, cifrar y auditar. No fija extensiones ni tamaño. La rama de criptografía solo admitía TXT UTF-8 y 10 MiB para su demostración; ese límite se mantiene por compatibilidad. La inclusión de PDF y las reglas de validación son provisionales hasta el acuerdo del equipo.

## Configuración
- `SECUREDOCS_DOCUMENT_ALLOWED_EXTENSIONS=txt,pdf`: lista de extensiones habilitadas. Puede limitarse a `txt` o `pdf`; no habilita formatos sin validador.
- `SECUREDOCS_DOCUMENT_MAX_BYTES=10485760`: tamaño por archivo, entre 1 byte y 10 MiB. Configuración inválida: el arranque se detiene.
- Un archivo por formulario. Antes del análisis multipart/CSRF se limita la solicitud al máximo de archivo más 64 KiB de sobrecarga y a ocho partes. Un archivo que exceda su límite devuelve 422; una solicitud que exceda los límites multipart devuelve 413. Esto no cambia el límite de la copia opcional usada para verificar firmas.
- Se rechazan archivos vacíos, nombres con controles, componentes de rutas, caracteres inseguros, nombres de dispositivo reservados y nombres sin base utilizable. El nombre seguro se guarda como metadato, nunca se usa como ruta de disco.
- **TXT:** UTF-8 válido (BOM permitido), con texto no vacío y sin caracteres de control salvo tabulación y saltos de línea. Una cabecera PDF no pasa como TXT.
- **PDF:** revisión básica de cabecera, cierre, `startxref` y su destino. No se confía en el MIME del cliente. No es un análisis completo de PDF ni detección de malware. No se renderiza en la app; se descarga como adjunto binario solo después de aplicar las reglas vigentes. Deshabilita PDF si no lo necesitas.
- Solo material ficticio. Durante el envío y el cifrado los bytes están en memoria, no se guardan como archivos temporales de la app. No habilitar buffering a disco en un proxy ni tratar esta demo como apta para documentos reales. SQLite conserva metadatos en claro y contenido cifrado.

## Persistencia, permisos y auditoría
- Un solo `ProtectedDocument` (`crypto_documents`): UUID, propietario (`users.id`), departamento de la identidad de backend, clasificación, nombre seguro, tamaño, SHA-256, fecha, asignación existente de gerente firmante y sobre AES-256-GCM. Se mantiene el formato de metadatos autenticados (AAD), sin alterar el esquema ni invalidar documentos ya cifrados.
- `DocumentReadGrant` (`document_read_grants`): clave primaria compuesta documento/usuario, claves foráneas a documento, destinatario y otorgante, más fecha. Modela únicamente un permiso explícito de lectura; no sustituye `assigned_signer_id` ni concede firma.
- En una base existente, ejecuta `python -m flask --app app init-db` con la configuración de la instancia. Crea la nueva tabla si falta. No borra datos ni modifica columnas preexistentes.
- La carga requiere empleado autenticado con MFA y se revalida dentro de la transacción. Propietario y departamento salen de la sesión del backend, no del formulario. Se conserva la política restrictiva actual de listado, consulta y descarga. El listado solo consulta metadatos; ninguna ruta nueva lee documentos ni usa los nuevos permisos.
- La carga guardada emite `DOCUMENT_UPLOADED/SUCCESS` con el UUID; un rechazo de validación, de límite o por clave de cifrado no disponible emite `DOCUMENT_UPLOAD/FAILURE` con la ruta lógica. Rol y CSRF se registran como `ACCESS_DENIED/FAILURE` mediante los controles existentes. No se guardan nombres, contenidos ni secretos en estos eventos. Se conserva el contrato de auditoría existente: si su receptor falla, el registro no es atómico con el documento.
- Fase 4: acordar quién concede/revoca permisos, activarlos con una política de backend común para listado, consulta y descarga, conservar la firma solo para el gerente asignado y completar P08/P09 con casos permitidos y denegados. No presentar los permisos persistidos en esta fase como permisos activos.
