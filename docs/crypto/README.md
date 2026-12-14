# Entrega de Persona 3: criptografía y firma digital

En mi parte implementé RF05, RF06 y RF07 y validé P04–P07 dentro de la aplicación Flask con la autenticación y el MFA existentes. Posteriormente integré el trabajo documental entregado por Moisés y la base de criptografía/auditoría del equipo. El flujo admite TXT/PDF ficticios y utiliza una política común de permisos, con concesión y revocación de lectura. El [informe de integración vigente](../integracion/estado.md) documenta la incorporación y sus límites.

## Estado de mi parte

| Responsabilidad | Estado |
|---|---|
| AES-256-GCM y descifrado autorizado | Implementados y probados |
| SHA-256 y detección de alteraciones | Implementados y probados |
| Generación, protección y rotación de claves RSA | Implementadas y probadas |
| Firma y verificación digital | Implementadas y probadas |
| Interfaz de firma y verificación | Implementada en `/crypto` |
| P04, P05, P06 y P07 | Aprobadas, con registros técnicos reproducibles |
| Informe de mecanismos y evidencias | Incluido en esta carpeta |
| Integración con gestión documental de Moisés | Incorporada en `feature/documents-authz` y sometida a las pruebas conjuntas |
| Auditoría persistente de Ariel | Integrada mediante el receptor existente y eventos compatibles |
| HTTPS | Configuración de Ariel conservada; nueva captura Wireshark pendiente de validación grupal |

Mi módulo y la gestión documental están conectados en la rama de documentos. La aprobación del resultado conjunto, su fusión a `dev` y la demostración grupal siguen siendo pasos del equipo. Los informes iniciales de esta carpeta conservan el contexto de mi primera entrega; para el estado actual uso el informe de integración.

| Entregable | Ubicación |
|---|---|
| Implementación, decisiones y limitaciones del informe técnico | [implementation.md](implementation.md) |
| Arquitectura, modelo de datos y contrato con el equipo | [integration.md](integration.md) |
| Matriz P04–P07, procedimientos y evidencias | [test-results.md](test-results.md) |
| Instalación, demostración y defensa individual | [manual-and-defense.md](manual-and-defense.md) |
| Ejecución técnica P04–P07, con hashes y resultados reales | [evidence/p04-p07.json](evidence/p04-p07.json) |
| Código criptográfico | [app/crypto](../../app/crypto) |
| Interfaz HTML | [app/templates/crypto](../../app/templates/crypto) |
| Pruebas automatizadas | [tests/crypto](../../tests/crypto) |
| Datos ficticios | [original.txt](samples/original.txt), [alterado.txt](samples/alterado.txt) |

## Inicio rápido

Para ejecutar mi módulo, primero instalo las dependencias en `.venv`, preparo un `.env` privado con `scripts/configure_crypto.py` y creo las tablas con `init-db`. Después creo un administrador y los usuarios ficticios desde la interfaz. Dejé el procedimiento completo en la guía de instalación.

```powershell
.venv\Scripts\python.exe -m flask --app app create-admin
.venv\Scripts\python.exe -m flask --app app run --host 127.0.0.1
```

Abre `http://127.0.0.1:5000/`, vincula MFA, crea un empleado y un gerente en Operaciones y sigue [la demostración](manual-and-defense.md#demostración-de-p04p07).

## Trabajo en ramas

Preparé mi entrega en `feature/cryptography`, desde `origin/dev` (`117bcae`). Al revisar el repositorio, encontré las ramas remotas `main`, `dev`, `feature/auth-mfa` y `feature/https-audit`; todavía no había una rama documental remota. Por eso desarrollé un puente documental mínimo y dejé documentada la integración pendiente. Mantengo `main` sin modificaciones.

Antes de publicar, reviso `git diff` y `git status` y agrego únicamente código, pruebas y documentación. Dejé `.env`, `.venv`, `instance/` y claves PEM excluidos por `.gitignore`. Uso estos comandos desde mi rama:

```powershell
git add app/crypto app/templates/crypto tests/crypto scripts docs/crypto
git add app/__init__.py app/auth/audit.py app/templates/base.html app/static/auth.css .env.example README.md
git commit -m "feat(crypto): implemento cifrado y firma digital"
git push -u origin feature/cryptography
```

Para integrar mi trabajo, el destino del pull request es `dev`, con título `Criptografía documental: AES-GCM, SHA-256 y firmas RSA` y la matriz de pruebas de esta carpeta. En la integración final debo ejecutar también las pruebas de las Personas 2 y 4. Publicar mi rama no modifica `main` ni fusiona automáticamente el módulo.
