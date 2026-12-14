# Matriz y evidencias P04–P07

## Entorno y alcance de la ejecución

Ejecuté la validación local en Windows con CPython 3.14.7, Flask 3.1.3, cryptography 51.0.1, SQLAlchemy 2.1.10 y pytest 9.0.3, usando las dependencias fijadas con hash del repositorio. El README original recomienda CPython 3.13; para mi validación utilicé el Python 3.14 disponible en el equipo.

Obtuve **92 pruebas aprobadas: 40 de autenticación y 52 de criptografía**. Guardé la salida íntegra en [evidence/pytest.txt](evidence/pytest.txt) y el resultado estructurado en [evidence/pytest-results.xml](evidence/pytest-results.xml). También ejecuté P04–P07 de forma independiente y registré fecha, pasos, resultados, hashes, tamaños y eventos en [evidence/p04-p07.json](evidence/p04-p07.json). Presento estos archivos como registros técnicos de ejecución; no como capturas de navegador ni evidencia TLS.

## Matriz de resultados

| ID | Objetivo | Precondiciones | Pasos ejecutados | Resultado esperado | Resultado obtenido y evidencia |
|---|---|---|---|---|---|
| P04 | Cargar, almacenar cifrado y recuperar bajo autorización | Empleado activo, sesión con MFA, claves configuradas, original.txt ficticio | Iniciar sesión y MFA; cargar TXT; inspeccionar BLOB y SQLite; descargar como propietario | AES-256-GCM persistido, original ausente de almacenamiento claro y descarga idéntica | PASS: BLOB distinto del original, nonce de 12 bytes, etiqueta de 16 bytes y descarga idéntica. JSON P04; `test_upload_ciphertext_and_authorized_recovery_P04` |
| P05 | Detectar modificación por SHA-256 y autenticación | Original cifrado y copia con importe cambiado | Calcular hashes; enviar alterado.txt; adicionalmente modificar campos de almacenamiento en bases aisladas | Hash diferente; alteración señalada; almacenamiento dañado no se descifra | PASS: `NO COINCIDE`; las alteraciones en cifrado/metadatos bloquean descarga con 409. JSON P05; `test_hash_alteration_local_copy_P05`, `test_stored_tampering_blocks_download_and_signature_P05_P07` |
| P06 | Firmar documento y verificarlo | Gerente activo con MFA, asignación explícita, clave RSA generada | Asignar desde propietario; generar RSA-3072; firmar; verificar original y copia idéntica | Firma RSA-PSS válida vinculada al gerente de sesión | PASS: firma de 384 bytes, resultado `VÁLIDA`, clave privada persistida cifrada. JSON P06; `test_sign_and_verify_P06`, `test_original_copy_passes_hash_and_signature` |
| P07 | Invalidar la firma para una copia modificada | Firma P06 conservada y copia alterada | Mantener firma; verificar alterado.txt; probar además firma y material criptográfico dañados | Copia alterada no pasa hash ni firma | PASS: `NO COINCIDE` e `INVÁLIDA`; verificación emite FAILURE. JSON P07; `test_altered_signed_copy_invalid_P07`, `test_rsa_valid_signature_P06_and_altered_message_P07` |

Las bases de prueba se crean aparte; no se modifica la base usada para la aplicación. Los UUID, nonces, firmas PSS y huellas RSA cambian entre ejecuciones, de modo que no deben compararse con valores fijos de una corrida anterior. El vector SHA-256 de `abc` sí tiene un resultado estándar fijo y está comprobado.

## Cobertura adicional de seguridad

- Alteración de nonce, ciphertext, nonce de envoltura y clave envuelta; clave maestra, contexto o hash incorrectos.
- Manipulación de nombre, departamento, tamaño, clasificación o digest persistido.
- Empleado ajeno, gerente no asignado y administrador sin acceso al contenido.
- Empleado que intenta firmar y cliente que envía otro ID como supuesto firmante.
- Cambio de departamento, sesión revocada y revalidación directa del servicio dentro de la transacción.
- Rotación RSA con firmas históricas válidas y una única clave activa.
- Firma duplicada, firma modificada, firmante cambiado y claves públicas o privadas manipuladas.
- Falta o reutilización de clave maestra, persistencia tras una nueva instancia Flask y fallo cerrado con clave equivocada.
- CSRF, acceso anónimo, TXT vacío/inválido, archivo excesivo y límite antes del parseo de formularios.
- Carga superior al umbral habitual de spooling sin recurrir a archivos temporales de Werkzeug.

## Reproducir la evidencia

Desde la raíz, con `.venv` instalada:

```powershell
New-Item -ItemType Directory -Force -Path instance | Out-Null
$cryptoTestDir = Join-Path 'instance' ('pytest-' + [guid]::NewGuid().ToString('N'))
.venv\Scripts\python.exe -m pytest -ra tests --basetemp $cryptoTestDir
.venv\Scripts\python.exe scripts/crypto_evidence.py
```

Para volver a guardar el XML y la salida técnica:

```powershell
$cryptoTestDir = Join-Path 'instance' ('pytest-' + [guid]::NewGuid().ToString('N'))
.venv\Scripts\python.exe -m pytest -ra tests --basetemp $cryptoTestDir --junitxml=docs/crypto/evidence/pytest-results.xml 2>&1 | Tee-Object -FilePath docs/crypto/evidence/pytest.txt
if ($LASTEXITCODE -ne 0) { throw 'La suite tiene fallos; revisar evidencia.' }
```

`crypto_evidence.py` genera credenciales y secretos nuevos únicamente para su proceso, completa login y MFA reales mediante `Flask.test_client`, cifra y firma en una base temporal aislada y la elimina al terminar. Solo exporta resultados y datos públicos; no exporta contraseñas, TOTP, claves maestras o privadas. El factor de trabajo reducido de contraseñas se usa exclusivamente dentro de estas pruebas; la configuración normal conserva scrypt `131072:8:1`.

Para una evidencia visual adicional, sigue la guía manual y captura las pantallas de resultados. No presentes estos registros como prueba de Wireshark, HTTPS o persistencia de auditoría: P10/P11 y la matriz consolidada P01–P11 corresponden a la integración del equipo.
