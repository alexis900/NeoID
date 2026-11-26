# Backlog propuesto

Issues previstas. No están creadas todavía. Se crearán con labels `area/*`, `kind/*`, `priority/*` y milestones M0–M9.

## M0 — NeoUI

| # | Título | Área |
|---|---|---|
| 1 | Archivar NeoUI 0.1.0 y preparar rama de reescritura | neoui |
| 2 | Tokens en tres capas y contrato TS/CSS | neoui |
| 3 | AppShell, Sidebar y Header accesibles | neoui |
| 4 | Formularios base: campos, radio, switch, password, search | neoui |
| 5 | Table y DataTable con orden, selección y estados | neoui |
| 6 | Dialog, ConfirmDialog, Drawer y Tooltip | neoui |
| 7 | Toast provider y cola accesible | neoui |
| 8 | Catálogo, axe y pruebas visuales | neoui |

## M1 — Fundaciones

| # | Título | Área |
|---|---|---|
| 9 | Workspace Cargo, toolchain y lint | infra |
| 10 | Configuración validada y fallo rápido | core |
| 11 | Pool SQLx, migraciones y convenciones | infra |
| 12 | Errores `problem+json`, request ID y tracing | api |
| 13 | Health, readiness y métricas | infra |
| 14 | Dockerfile, Compose y proxy TLS | infra |
| 15 | CI backend, frontend, contrato y seguridad | infra |
| 16 | AGENTS.md, ADRs y documentación base | docs |
| 17 | `xtask check-arch` de límites entre módulos | infra |
| 18 | Verificación de Conventional Commits en CI | infra |

## M2 — Identidades y organizaciones

| # | Título | Área |
|---|---|---|
| 19 | Identidades, emails y verificación | identity |
| 20 | Organizaciones, slug y políticas | orgs |
| 21 | Membresías e invitaciones | orgs |
| 22 | `TenantScope` y middleware de ámbito | core |
| 23 | Cambio de organización activa | authn |
| 24 | Tests de aislamiento cross-tenant | security |
| 25 | Pantallas de organización y miembros | web |

## M3 — Autenticación y sesiones

| # | Título | Área |
|---|---|---|
| 26 | Credenciales Argon2id y política de contraseñas | authn |
| 27 | Login, logout y sesiones idle/absoluta | authn |
| 28 | Revocación de sesiones y cierre global | authn |
| 29 | Recuperación de cuenta por email | authn |
| 30 | Throttle, backoff y anti-enumeración | security |
| 31 | Pantallas de login y recuperación | web |

## M4 — MFA y step-up

| # | Título | Área |
|---|---|---|
| 32 | TOTP: enrollment y verificación | authn |
| 33 | Recovery codes y consumo único | authn |
| 34 | `amr`/`aal` y step-up | authn |
| 35 | Pantallas de MFA y step-up | web |

## M5 — Autorización

| # | Título | Área |
|---|---|---|
| 36 | Catálogo de permisos y roles de sistema | authz |
| 37 | Roles personalizados y asignación por grupo | authz |
| 38 | Evaluador de permisos y middleware | authz |
| 39 | Último owner y no amplificación | authz |
| 40 | Matriz de tests de autorización | security |
| 41 | Prueba de concepto OIDC y ratificación D2/D3 | oidc |
| 42 | Pantallas de grupos y roles | web |

## M6 — Aplicaciones y OIDC/OAuth

| # | Título | Área |
|---|---|---|
| 43 | Aplicaciones y clientes OAuth | apps |
| 44 | Redirect URIs y validación exacta | apps |
| 45 | Authorization endpoint y consentimiento | oidc |
| 46 | Token endpoint, PKCE y códigos de un uso | oidc |
| 47 | ID/Access tokens, JWKS y discovery | oidc |
| 48 | Refresh rotation y detección de reutilización | oidc |
| 49 | UserInfo, revocación y logout | oidc |
| 50 | Políticas de acceso por aplicación | apps |
| 51 | Arnés de conformidad OIDC | security |
| 52 | Pantallas de aplicaciones y clientes | web |

El diseño de permisos por aplicación y el onboarding de NeoDNS se trackean en la issue [#72](https://github.com/alexis900/NeoID/issues/72).

## M7 — Auditoría y endurecimiento

| # | Título | Área |
|---|---|---|
| 53 | Taxonomía y emisión de auditoría | audit |
| 54 | Cadena de integridad y verificación | audit |
| 55 | Consulta, filtros y exportación | audit |
| 56 | Rotación de claves y master key | security |
| 57 | Cabeceras, CSP y rate limits globales | security |
| 58 | Revisión de seguridad y threat model | security |

## M8 — Consola completa

| # | Título | Área |
|---|---|---|
| 59 | Sesiones, MFA y consentimientos del usuario | web |
| 60 | Auditoría y ajustes de organización | web |
| 61 | Accesibilidad AA y responsive | web |
| 62 | E2E Playwright de flujos críticos | quality |

## M9 — Estabilización

| # | Título | Área |
|---|---|---|
| 63 | Conformidad OIDC ampliada y fuzzing | quality |
| 64 | Carga, backup/restore y upgrade | operations |
| 65 | OpenAPI, runbook y guía de despliegue | docs |
| 66 | Release 1.0.0 y checklist | release |

## Labels

```text
area/core        area/identity     area/orgs        area/groups
area/authn       area/authz        area/apps        area/oidc
area/audit       area/api          area/server      area/web
area/neoui       area/infra        area/security    area/docs
kind/feature     kind/security     kind/docs        kind/infra
kind/test        kind/release
priority/high    priority/medium   priority/low
```

## Regla de cierre

Un issue solo se cierra con todos sus checkboxes marcados. Si algún criterio no se cumple, se deja abierto y se reporta explícitamente en el PR.
