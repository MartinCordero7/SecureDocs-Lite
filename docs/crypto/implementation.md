# Informe técnico: protección criptográfica documental

## Alcance y resultado

Como responsable de la Persona 3, implementé cifrado y descifrado autorizado con AES-256-GCM (RF05), cálculo y comprobación SHA-256 (RF06) y firma y verificación RSA (RF07). Incluí persistencia SQLite, interfaz web y pruebas reproducibles P04–P07. Reutilicé los usuarios, roles, MFA, sesiones revocables, CSRF y el contrato de auditoría existentes.

Limité la carga de demostración a TXT UTF-8 ficticios de hasta 10 MiB. Con este puente puedo probar un flujo completo antes de incorporar la política de tipos de archivo y el modelo documental definitivo de la Persona 2. No considero completados el proyecto grupal ni P08–P11 a partir de mi entrega.

## Confidencialidad: AES-256-GCM

En `app/crypto/primitives.py` utilicé `cryptography.hazmat.primitives.ciphers.aead.AESGCM`. Genero para cada documento una clave de datos aleatoria de 256 bits y un nonce aleatorio de 96 bits. La biblioteca devuelve el cifrado con una etiqueta de autenticación de 128 bits. Detengo el descifrado si falla la autenticación y no devuelvo contenido parcial.

Cifro la clave de datos con una clave maestra de 256 bits y un nonce independiente. Elegí este esquema para que cada documento tenga su propia clave sin guardar claves de datos en claro. Cargo la clave maestra desde `SECUREDOCS_CRYPTO_MASTER_KEY`, en Base64 estándar; no la guardo en SQLite ni en Git.

El contexto AAD es JSON canónico con versión, UUID, propietario, departamento, nombre saneado, clasificación, tamaño y hash del documento. Estos datos permanecen visibles como metadatos, pero AES-GCM autentica su asociación con el contenido. Cambiar esos campos o intercambiar un cifrado entre documentos impide recuperar el original. El envoltorio de claves incorpora además un prefijo de dominio diferente al de las claves RSA.

Almaceno los documentos como BLOB cifrado en `crypto_documents.ciphertext`. Mantengo los bytes originales en memoria del proceso. Implementé `ProtectedUploadRequest` para evitar que Werkzeug vuelque cargas de este módulo a archivos temporales y apliqué el límite HTTP antes de que CSRF procese multipart. Configuré la descarga con attachment, `application/octet-stream` y `Cache-Control: no-store`.

Basé el diseño en el contrato de [cifrado autenticado de cryptography](https://cryptography.io/en/latest/hazmat/primitives/aead/): un nonce no debe reutilizarse con una misma clave y los errores de autenticación deben rechazar el descifrado.

## Integridad: SHA-256

Calculo SHA-256 sobre los bytes originales antes de cifrar, almaceno su representación hexadecimal de 64 caracteres y la incorporo al AAD. Al recuperar el documento, primero autentico AES-GCM y después comparo el hash con `hmac.compare_digest`.

Desarrollé una pantalla que permite adjuntar una copia local para compararla con el hash registrado. En mis archivos de ejemplo cambié el importe ficticio de USD 100 a USD 900: la comparación indica `NO COINCIDE`. Combiné hash, cifrado autenticado y firma digital porque un hash aislado no autentica al remitente.

## Autenticidad: RSA-PSS

Cada gerente genera una clave RSA de 3072 bits con exponente 65537. La clave privada se serializa en PKCS#8 DER en memoria y se protege con AES-256-GCM bajo la clave maestra, un nonce nuevo y un contexto que incluye el identificador de la clave. La clave pública se almacena como PEM SubjectPublicKeyInfo; su huella es SHA-256 del DER público.

Implementé la firma con RSA-PSS, SHA-256, MGF1-SHA256 y sal de 32 bytes. Firmo un manifiesto JSON canónico que incluye versión, UUID documental, SHA-256 de los bytes, ID del firmante, ID de clave y fecha UTC. Así vinculo la firma al contenido y al documento concreto. Utilicé la API normal de firma con SHA-256 sobre el manifiesto; no apliqué `Prehashed` ni acepté un hash del navegador como contenido confiable para firmar.

Antes de firmar, el servicio autentica y descifra el documento almacenado. El ID del firmante se toma de la sesión revalidada, nunca del formulario. Se exige el rol gerente y una asignación explícita. La clave pública debe corresponder a la privada protegida y a su huella registrada.

La verificación comprueba integridad del almacenamiento, coincidencia del hash de la copia cuando existe, relación entre clave y firmante, huella pública y firma RSA. Si se altera la copia, la firma original deja de ser válida para esa copia. Si se altera el cifrado, no se libera el contenido y la pantalla marca integridad fallida y firma inválida. Un documento sin firmas se presenta explícitamente como tal.

Elegí PSS y los formatos de clave siguiendo la [documentación RSA de cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/).

## Gestión de claves

La configuración rechaza claves maestras de longitud o codificación incorrectas y su reutilización como clave TOTP o secreto de sesión. Sin clave maestra, el resto de autenticación sigue disponible, pero las operaciones criptográficas que la necesitan responden 503.

La generación de una clave RSA nueva retira la anterior para firmas nuevas. Las claves públicas históricas y sus firmas permanecen disponibles; una firma previa continúa verificándose tras la rotación. Hay un índice SQLite que permite como máximo una clave activa por usuario. Se rechaza una firma duplicada del mismo documento con la misma clave.

La clave maestra debe conservarse estable y respaldarse fuera de Git junto con un respaldo protegido de la base. Cambiarla directamente no rota documentos existentes y hace imposible abrirlos con la nueva clave. Esta versión no incluye migración de clave maestra, HSM, borrado criptográfico de históricos ni recuperación de claves perdidas.

## Autorización y auditoría

Los servicios públicos revalidan la sesión y los atributos dentro de una transacción `BEGIN IMMEDIATE`, antes de leer, descifrar, asignar o firmar. La política de demostración permite al empleado acceder a sus propios documentos del mismo departamento; el gerente accede a los asignados explícitamente. El administrador no obtiene acceso al contenido por su rol. El contenido permanece inmutable tras cargarse; una versión nueva se representa mediante otra carga y UUID.

Incorporé eventos de carga, descarga, asignación, firma, verificación, fallo de integridad y creación de clave. Para los rechazos utilicé `ACCESS_DENIED`. Excluí de los eventos los bytes del documento y los secretos. La persistencia de auditoría corresponde a la Persona 4; mantuve el receptor inyectable para su integración.

## Dificultades resueltas y límites

Cuando preparé mi módulo, la gestión documental definitiva aún no estaba publicada en una rama remota. Incorporé un puente mínimo, separado en tablas `crypto_*`, y documenté el contrato de integración. Durante las pruebas detecté un problema de respuesta 403 dentro del manejador de excepciones de Flask y lo corregí devolviendo la respuesta directamente. También revisé las cargas grandes y evité el almacenamiento temporal de texto claro.

La aplicación usa una clave maestra custodiada por el servidor. Un atacante con control del proceso y de sus secretos puede descifrar y firmar; las firmas no prueban custodia exclusiva del usuario. La sustitución conjunta de una clave pública y su huella por un administrador de base de datos tampoco se resuelve sin un ancla de confianza externa. Las huellas mostradas sirven para contraste y diagnóstico, no constituyen una PKI. La fecha firmada es la del servidor, sin sello de tiempo de una autoridad externa.

El esquema protege frente a alteraciones de los elementos autenticados y firmados bajo las claves esperadas. No detecta restaurar una versión antigua coherente de toda la base. Los metadatos no se cifran. La memoria y el archivo `.env` dependen de la protección del sistema operativo. La aleatoriedad de nonces de la clave maestra es adecuada al alcance académico y debe revisarse antes de escalar el volumen. HTTPS, análisis Wireshark y consolidación de auditoría se validan en la integración grupal.
