# Revisión técnica de RF01, RF02 y RF03

Revisión del módulo Flask y sus dependencias con fecha 9 de diciembre de 2026. Se revisaron configuración, rutas, formularios, plantillas, persistencia, contratos, pruebas y archivos candidatos a Git.

## Hallazgos y correcciones

| Severidad | Hallazgo | Corrección y verificación |
|---|---|---|
| Media | Una respuesta MFA en vuelo podía emitir una sesión después de cancelar el desafío. | La sesión se vincula al desafío mediante una derivación HMAC opaca. La cancelación elimina el desafío y la sesión asociada dentro de la misma transacción. La prueba reproduce ambos pasos y comprueba que la ruta privada queda bloqueada. |
| Media | Guardar un formulario abierto antes de una desactivación podía restaurar involuntariamente el estado anterior. | La edición y los restablecimientos comprueban la versión del perfil dentro de la transacción y devuelven `409` ante conflictos. Las pruebas comprueban que se conservan el estado y las credenciales vigentes. |
| Media | El restablecimiento de credenciales volvía a solicitar la contraseña de administrador sin comprobar que aún disponía de su autenticador. | El restablecimiento exige un TOTP nuevo del administrador y consume su intervalo en la misma transacción que el cambio. Los intentos usan los límites existentes de contraseña y MFA. [OWASP MFA Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html#changing-mfa-factors). |
| Media | pytest 9.0.2 estaba afectado por CVE-2025-71176 en el manejo de directorios temporales en UNIX. | Se actualizó a 9.0.3 y se regeneró el archivo de dependencias de pruebas con hashes. La auditoría posterior reportó cero avisos en el entorno instalado. [Aviso PYSEC-2026-1845](https://osv.dev/vulnerability/PYSEC-2026-1845). |
| Baja | El restablecimiento verificaba una contraseña con scrypt mientras retenía el bloqueo de escritura de SQLite. | Las operaciones scrypt se hacen antes del bloqueo. En la transacción se revalida la cuenta del actor, la versión del destinatario y el paso TOTP. |

La revisión no reprodujo un acceso autenticado que omitiera TOTP ni una elevación a `ADMIN` a través de las rutas HTTP del módulo. Las pruebas cubren también el acceso directo a todas las vistas administrativas y a la renovación de contraseña cuando solo existe un desafío parcial.

## Controles comprobados

- **RF01.** Los hashes de producción usan scrypt con sal. Los errores de credenciales son genéricos y el límite precede a la verificación. El estado de sesión y la cuenta activa se consultan juntos en el servidor. La expiración es absoluta de ocho horas y al cerrar se invalida el registro de servidor.
- **RF02.** El desafío dura cinco minutos. El QR se limita a ese desafío y se sirve sin caché. El secreto queda cifrado con Fernet y clave independiente. El paso TOTP se consume dentro de una transacción. Se probaron caducidad, reutilización, concurrencia y texto cifrado alterado.
- **RF03.** Todas las rutas de administración exigen una cuenta activa, MFA y rol `ADMIN`. Las escrituras vuelven a comprobar el rol en la transacción. La protección del último administrador se verificó ante cambios simultáneos. El formulario asigna únicamente campos de perfil permitidos.
- **Integración.** Los contratos entregan identidad inmutable y actual al entrar a la solicitud, guardas de autenticación y roles, y eventos UTC sin material de autenticación. Las escrituras de otros módulos que requieran una decisión atómica deben revalidar su política en su propia transacción. [Contratos y ejemplos](integration.md).

## Evidencia automática y dependencias

La suite completa pasó **40 de 40** pruebas con avisos tratados como errores, incluyendo P01–P03. La ejecución usó Python 3.13.13, SQLite 3.50.4 y pytest 9.0.3 en Windows. El reporte JUnit y los análisis JSON se generaron localmente en rutas ignoradas. [Matriz y comando de prueba](test-results.md).

| Comprobación | Resultado |
|---|---|
| `uv pip check` | 29 paquetes compatibles |
| `pip-audit 2.10.0` sobre `requirements.txt` | 24 paquetes, cero avisos en el servicio consultado |
| `pip-audit 2.10.0` sobre el entorno de pruebas instalado | 29 paquetes, cero avisos en el servicio consultado |
| OSV para Bootstrap 5.3.8 | Cero avisos para la versión consultada. El SHA-384 del CSS local coincide con el publicado |
| Detect Secrets 1.5.0 e inventario de Git | Los resultados de palabras clave correspondieron a nombres de eventos, campos o valores sintéticos de pruebas. Las claves locales, las bases SQLite, los entornos, las cachés y los informes temporales están ignorados |

## Límites antes de la integración

- **Despliegue.** Python 3.13.13 y su SQLite 3.50.4 corresponden al entorno local probado. El control de dependencias PyPI excluye las bibliotecas nativas del intérprete. Hay revisiones de seguridad posteriores tanto para CPython 3.13 como para SQLite. El módulo usa consultas ORM parametrizadas sobre su propia base y carece de rutas que acepten SQL o bases externas. El entorno de integración debe emplear un intérprete y bibliotecas nativas con los parches de su distribuidor. [Versiones Python](https://www.python.org/downloads/release/python-31318/) · [Avisos SQLite](https://www.sqlite.org/cves.html).
- **Recuperación.** La contraseña temporal sigue vigente hasta su cambio o revocación administrativa. La entrega depende de un canal verificado. La recuperación del segundo factor del único administrador requiere el procedimiento operativo del equipo.
- **Integración externa.** Quedan por validar el proxy HTTPS real, el origen suministrado al límite de intentos, la decisión de permisos documentales y la persistencia de auditoría para RF10. En SQLite las escrituras se serializan y el equipo debe dimensionar la concurrencia de scrypt.
- **Evidencia manual.** La interacción con un autenticador y las capturas del navegador siguen pendientes. [Preparación PowerShell, pasos y capturas](manual-validation.md).
