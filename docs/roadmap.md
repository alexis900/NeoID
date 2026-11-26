# Roadmap

Hitos pequeños y verificables. Cada hito tiene una puerta de salida objetiva; no se avanza sin cumplirla.

```text
M0 NeoUI 0.1 ─┬─► M2 ─► M3 ─► M4 ─► M5 ─► M6 ─► M7 ─► M8 ─► M9
M1 NeoID base ─┘
```

M0 y M1 pueden avanzar en paralelo. La consola funcional empieza en M2 con lo que exista de NeoUI; M8 es completitud, no inicio.

## M0 — NeoUI desde cero

**Versión:** NeoUI 0.1.0

**Objetivo:** rebanada vertical suficiente para la consola de NeoID.

**Entregables:**

- Tag `archive/0.1.0` y rama `rewrite/0.1.0`.
- Tokens en tres capas y contrato TypeScript/CSS.
- `AppShell`, `Sidebar`, `Header`, `PageHeader`.
- Formularios base, `Table`/`DataTable`, `Dialog`, `ConfirmDialog`, `Toast`.
- Catálogo, axe y regresión visual en claro/oscuro/compacto.

**Puerta:** CI verde; axe sin violaciones críticas ni serias; teclado completo en AppShell, Dialog y Menu; tag 0.1.0 publicado.

## M1 — Fundaciones

**Versión:** 0.0.1

**Objetivo:** esqueleto operable y verificable, sin lógica de negocio.

**Entregables:**

- Workspace Cargo, toolchain fijada, lint y `deny.toml`.
- Configuración validada con fallo rápido.
- Pool SQLx, migraciones y convenciones.
- Errores `problem+json`, request ID, tracing y métricas.
- `/healthz`, `/readyz`.
- Dockerfile, Compose y proxy TLS.
- CI backend, frontend, contrato y seguridad.
- `AGENTS.md`, ADRs y `xtask check-arch`.
- Verificación de mensajes de commit.

**Puerta:** `docker compose up` deja el servicio healthy desde un host limpio; migraciones desde base vacía; CI verde; `check-arch` detecta una violación de prueba.

## M2 — Identidades y organizaciones

**Versión:** 0.1.0

**Objetivo:** identidad global y pertenencia múltiple con aislamiento demostrado.

**Entregables:**

- Identidades, emails y verificación.
- Organizaciones, políticas, membresías e invitaciones.
- `TenantScope` y middleware de ámbito.
- Cambio de organización activa.
- Tests cross-tenant por recurso.
- Pantallas básicas de organización y miembros sobre NeoUI 0.1.

**Puerta:** una identidad pertenece a dos organizaciones sin duplicar cuenta; toda petición cross-tenant devuelve 404 y audita `denied`.

## M3 — Autenticación y sesiones

**Versión:** 0.2.0

**Objetivo:** login seguro y ciclo de vida de sesión completo.

**Entregables:**

- Argon2id y política de contraseñas.
- Login, logout, sesiones idle/absoluta.
- Revocación individual y global.
- Recuperación por email.
- Throttle, backoff y anti-enumeración.

**Puerta:** sesión revocada falla en la siguiente petición; tiempos y mensajes equivalentes para usuario existente e inexistente; bloqueo tras umbral.

## M4 — MFA y step-up

**Versión:** 0.3.0

**Objetivo:** segundo factor y elevación de privilegios.

**Entregables:**

- Enrollment TOTP con QR y confirmación.
- Verificación, rechazo de replay y desactivación.
- Recovery codes de un solo uso.
- `amr`/`aal` y step-up para operaciones sensibles.

**Puerta:** código reutilizado rechazado; recovery code de un solo uso; operación sensible sin step-up reciente rechazada.

## M5 — Autorización

**Versión:** 0.4.0

**Objetivo:** permisos, roles y políticas verificables.

**Entregables:**

- Catálogo de permisos y roles de sistema.
- Roles personalizados, asignación directa y por grupo.
- Evaluación y middleware de autorización.
- Último owner y no amplificación.
- Matriz de tests rol × permiso.
- Ratificación de D2/D3 con prueba de concepto OIDC.

**Puerta:** matriz completa en verde; no se concede un permiso no poseído; último owner protegido.

## M6 — Aplicaciones y OIDC/OAuth

**Versión:** 0.5.0

**Objetivo:** federación completa con aplicaciones.

**Entregables:**

- Aplicaciones, clientes, secretos y redirect URIs exactas.
- Consentimiento y selección de organización.
- Authorization Code + PKCE.
- ID/Access tokens, JWKS y discovery.
- Refresh rotation y detección de reutilización.
- UserInfo, revocación y logout.
- Políticas de acceso por aplicación.
- Permisos por aplicación con scopes 1:1 y claim `permissions`.
- Arnés de conformidad.

**Puerta:** flujo completo con `openidconnect`; casos negativos rechazados; reutilización de refresh revoca la familia; D2/D3 ratificadas por ADR.

## M7 — Auditoría y endurecimiento

**Versión:** 0.6.0

**Objetivo:** trazabilidad completa y superficie cerrada.

**Entregables:**

- Taxonomía de eventos y emisión en todos los módulos.
- Cadena de integridad y verificación.
- Consulta, filtros y exportación.
- Rotación de claves y master key probadas.
- Cabeceras, CSP y rate limits globales.
- Revisión de seguridad y threat model actualizado.

**Puerta:** toda acción sensible auditada; cadena verificada; rotación sin downtime; revisión sin hallazgos críticos abiertos.

## M8 — NeoUI y consola completa

**Versión:** 0.7.0

**Objetivo:** experiencia completa de administración y cuenta.

**Entregables:**

- Organización, miembros, invitaciones.
- Grupos y roles.
- Aplicaciones y clientes.
- Sesiones, MFA y consentimientos.
- Auditoría y ajustes.
- Accesibilidad AA, responsive y temas.
- E2E Playwright de flujos críticos.

**Puerta:** flujos críticos E2E en verde; axe sin violaciones críticas ni serias; sin primitivas duplicadas; navegación solo con teclado.

## M9 — Pruebas, documentación y estabilización

**Versión:** 0.8.0 → 1.0.0

**Objetivo:** release estable y operable.

**Entregables:**

- Conformidad OIDC ampliada y fuzzing de protocolo.
- Pruebas de carga con objetivos documentados.
- Backup/restore y upgrade desde versión anterior.
- OpenAPI, runbook y guía de despliegue.
- Revisión final de seguridad y checklist de release.

**Puerta:** criterios AC-01..AC-12 completos; migración documentada; backup/restore probado; tag `v1.0.0`.

## Después de 1.0 — integraciones

Estas capacidades no forman parte de 1.0 ni condicionan el diseño actual. Cada una exige un ADR con caso de uso, coste operativo y análisis de seguridad antes de empezar.

| Integración | Enfoque previsto |
|---|---|
| **LDAP de solo lectura** | Pasarela que consulta y autentica contra un directorio existente (OpenLDAP, Active Directory) y lo mapea a identidades y membresías de NeoID. NeoID **no** será servidor LDAP, no soportará unión de equipos Windows, GPO ni Netlogon. |
| SAML 2.0 | Federación de aplicaciones que no soportan OIDC. |
| SCIM | Aprovisionamiento de usuarios y grupos desde sistemas externos. |
| Passkeys/WebAuthn | Segundo factor sin contraseña, con el modelo preparado desde M4. |
| Federación social | Login con proveedores externos, tras revisar el impacto en soporte y privacidad. |

La pasarela LDAP se evaluará como adaptador aislado: credenciales y consultas salen de NeoID, nunca al revés; un fallo del directorio no debe degradar la autenticación local.

## Resumen

| Hito | Versión | Tema |
|---|---|---|
| M0 | NeoUI 0.1.0 | Interfaz compartida |
| M1 | 0.0.1 | Fundaciones |
| M2 | 0.1.0 | Identidades y organizaciones |
| M3 | 0.2.0 | Autenticación |
| M4 | 0.3.0 | MFA |
| M5 | 0.4.0 | Autorización |
| M6 | 0.5.0 | OIDC/OAuth |
| M7 | 0.6.0 | Auditoría y hardening |
| M8 | 0.7.0 | Consola completa |
| M9 | 1.0.0 | Estabilización |
