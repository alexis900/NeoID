# NeoID

NeoID es el sistema de identidad y acceso del ecosistema Neo. Proporciona identidades globales, organizaciones, autenticación, autorización y federación OpenID Connect / OAuth 2.0 para comunidades y aplicaciones independientes.

> **Estado: M6 completado (0.5.0).** Arquitectura, modelo de datos, seguridad y roadmap aprobados. Existen workspace, configuración validada, base de datos con migraciones, API operativa, contrato OpenAPI, imagen y Compose. Identidades, organizaciones, MFA, step-up, permisos, roles, grupos y un proveedor OpenID Connect/OAuth 2.0 completo están disponibles en la API y la consola. M7 (auditoría y endurecimiento) es el siguiente hito.

## Decisiones fundacionales

| Área | Decisión |
|---|---|
| Alcance | Comunidad |
| Directorio | Nativo NeoID (sin LDAP ni Active Directory) |
| Organización | Multi-organización desde el primer día |
| Despliegue | Docker y Linux |
| Backend | Rust + Axum |
| Frontend | React + TypeScript |
| Base de datos | PostgreSQL |
| Persistencia | SQLx |
| API | REST |
| Identidad web | OpenID Connect |
| Autorización | OAuth 2.0 |
| Contraseñas | Argon2id |
| MFA | TOTP |
| Interfaz | NeoUI, biblioteca compartida del ecosistema |

## Documentación

| Documento | Contenido |
|---|---|
| [Alcance](docs/scope.md) | Qué entra, qué no y qué se evaluará en el futuro |
| [Arquitectura](docs/architecture/overview.md) | Principios, módulos, runtime y despliegue |
| [Módulos](docs/architecture/modules.md) | Responsabilidades, dependencias y límites |
| [Repositorios](docs/architecture/repositories.md) | Relación entre NeoID y NeoUI |
| [Modelo de datos](docs/architecture/data-model.md) | Esquema, invariantes y retención |
| [NeoUI](docs/architecture/neoui.md) | Arquitectura de la interfaz compartida |
| [Modelo de amenazas](docs/security/threat-model.md) | Activos, actores y riesgos |
| [Controles de seguridad](docs/security/controls.md) | Parámetros exigibles en implementación |
| [Eventos de auditoría](docs/security/audit-events.md) | Taxonomía y reglas de emisión |
| [Perfil OIDC](docs/security/oidc-profile.md) | Superficie de protocolo implementada |
| [Roadmap](docs/roadmap.md) | Hitos, entregables y puertas de salida |
| [Criterios de aceptación](docs/acceptance-criteria.md) | Definition of Done y criterios verificables |
| [Decisiones](docs/decisions.md) | Registro de decisiones y pendientes |
| [Backlog propuesto](docs/issues.md) | Issues previstas por hito |
| [ADRs](docs/adr/) | Decisiones de arquitectura |

## Exclusiones

Quedan fuera del alcance de este proyecto: servidor LDAP, protocolo LDAP, Kerberos, KDC, controlador de dominio, compatibilidad con Active Directory, unión de equipos Windows a dominios, Group Policy, Netlogon y cualquier servicio de directorio externo. Consulta [docs/scope.md](docs/scope.md).

## Estructura prevista

```text
crates/            # monolito modular: core, dominios, api y servidor
migrations/        # migraciones SQL forward-only
web/               # consola React + TypeScript (NeoUI vía submódulo)
deploy/            # Docker, Compose, systemd e instalación Linux
docs/              # arquitectura, seguridad, operación y ADRs
```

## Versionado

- `0.0.x`: cambios internos sin funcionalidad relevante.
- `0.x.0`: hitos funcionales.
- `1.0.0`: primera versión estable.

El detalle está en [ADR-0005](docs/adr/0005-versioning-and-release.md).

## Flujo de trabajo

GitHub Issues es la fuente de verdad de planificación. Cada tarea se desarrolla en una rama propia, referencia su issue y cumple todos sus criterios de aceptación antes de cerrarse. Consulta [AGENTS.md](AGENTS.md).

## Seguridad

Para reportar una vulnerabilidad, consulta [SECURITY.md](SECURITY.md). No abras una issue pública.

## Licencia
Apache License 2.0. Consulta [LICENSE](LICENSE).

El código de este repositorio se distribuye bajo Apache-2.0. Las dependencias de terceros conservan sus licencias. NeoUI se consume como submódulo y también se distribuye bajo Apache-2.0 desde la versión 0.1.7.
