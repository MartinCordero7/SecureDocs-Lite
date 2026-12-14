# Integración de gestión documental y autorización

## Procedencia y alcance

Integré el trabajo documental entregado por Moisés en `SecureDocs-Lite_Codigo_Revisado.zip`, con su informe de revisión, sobre la rama remota `integracion/criptografia-auditoria` (`ab4812c`). Preparé el resultado en `feature/documents-authz`; no modifiqué directamente `dev` ni `main`.

Verifiqué que el SHA-256 del ZIP coincide con el informe recibido: `afacddeb469b9902485cf146a3305ab4f89f991f96cdacd8a47038ab057d7591`. El informe y su carpeta `revision/` son antecedentes externos de revisión, no instrucciones de ejecución ni código de la aplicación. Incorporé los 21 archivos del manifiesto documental y conservé los cambios más recientes del remoto que no formaban parte de ese manifiesto.

| Integrante | Responsabilidad | Estado de esta rama |
|---|---|---|
| Martín | Autenticación, MFA y usuarios | Reutilizados con sus pruebas |
| Moisés | Gestión documental, RBAC y ABAC | Código del ZIP incorporado y revisado |
| Ricardo | Criptografía y firma digital; incorporación del ZIP | Servicios conectados a la política documental común |
| Ariel | HTTPS y auditoría | Receptor persistente, menú, alias de eventos y configuración HTTPS conservados |

## Ajustes de integración

- Conservé las cookies seguras por defecto del script de configuración remoto. El ZIP contenía una versión anterior que generaba `SECUREDOCS_SECURE_COOKIE=0`; esa regresión no se incorporó.
- Conservé los alias `DOCUMENT_UPLOAD`, `DOCUMENT_DOWNLOAD` y `DOCUMENT_SIGN` hacia los valores canónicos `DOCUMENT_UPLOADED`, `DOCUMENT_DOWNLOADED` y `DOCUMENT_SIGNED`. Los nuevos eventos de consulta, listado y concesiones se añadieron al mismo contrato.
- Conservé la prueba del remoto que verifica las operaciones documentales en la pantalla de auditoría, sin sustituirla por una versión más antigua del ZIP.
- Corregí una diferencia entre Windows y Linux: Werkzeug renombra automáticamente `NUL.txt` a `_NUL.txt` en Windows. Ahora el validador rechaza el nombre de dispositivo normalizado antes de sanearlo. La prueba original que detectó el fallo se mantuvo.
- Unifiqué las instrucciones de instalación: generar las tres claves, ejecutar `init-db` y configurar HTTPS. Actualicé la arquitectura y el estado de integración de mi módulo criptográfico.

## Validación realizada

La ejecución final de Windows usa Python 3.14.7, pytest 9.0.3 y las dependencias fijadas con hashes del repositorio. Los resultados de Linux entregados por Moisés permanecen separados en `docs/documents/evidence/validation.txt`; no los presento como una ejecución realizada en este equipo.

La suite integrada terminó con **144 pruebas aprobadas, 0 fallidas, en 89.60 segundos**: las 142 de la incorporación inicial, más dos comprobaciones de integración para actualización de base y fallo de auditoría. Guardé la [salida de pytest](evidence/pytest.txt) y su [XML](evidence/pytest-results.xml). La comprobación HTTPS negoció TLS 1.3 y obtuvo HTTP 200 validando el certificado local; SQLite informó integridad correcta y cero infracciones de claves foráneas.

| Control | Verificación |
|---|---|
| P01–P03 | Pruebas de autenticación y MFA existentes |
| P04 | TXT/PDF ficticios cifrados y recuperación autorizada idéntica |
| P05–P07 | Hash, integridad, firma RSA y rechazo de alteraciones |
| P08 | Denegación por defecto, incluido administrador sin concesión; firma solo por gerente asignado |
| P09 | Departamento, propiedad, concesión explícita y revocación efectiva sin cerrar sesión |
| P11 | Persistencia de operaciones permitidas y denegadas y consulta administrativa |
| Actualización | Simulación del esquema previo sin concesiones; dos ejecuciones de `init-db` añaden solo `document_read_grants`, conservan el cifrado y permiten recuperar los bytes originales |
| Fallo de auditoría | Fallo real simulado al insertar `audit_events`: operación documental completada, evento ausente y error registrado |
| HTTPS | Comprobación independiente con certificado local validado y `GET /auth/login`; evidencia en [https.json](evidence/https.json) |

Para repetir la suite desde PowerShell, con `.venv` instalada:

```powershell
New-Item -ItemType Directory -Force -Path instance | Out-Null
$integrationTestDir = Join-Path 'instance' ('pytest-' + [guid]::NewGuid().ToString('N'))
.venv\Scripts\python.exe -m pytest -ra tests --basetemp $integrationTestDir
```

La guía de [Persona 2](../documents/persona2.md) explica P04/P08/P09 y su defensa. El [README](../../README.md) contiene el orden de arranque, la política configurable y la generación del certificado con OpenSSL.

## Límites y cierre grupal

La auditoría no es transaccional con el documento: esta integración no garantiza un evento persistido ante fallo del receptor. El validador PDF comprueba una estructura básica y no sustituye un análisis de malware. Los metadatos no se cifran y la revocación no retira copias ya descargadas. Una asignación de gerente es independiente de una concesión de lectura; revocar esta última no elimina la primera.

Conservé la captura P10 de Ariel que ya estaba rastreada. No generé una nueva captura Wireshark ni revalidé sus paquetes en esta incorporación. El equipo debe revisar esa evidencia y completar su demostración final, aprobar la rama documental y fusionar por revisión a `dev` antes de promover el resultado a `main`.

El ZIP original, sus parches, entornos, bases, secretos, certificados privados y archivos de revisión no forman parte del commit documental.
