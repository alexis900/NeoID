# Remediación de la PR #167 — MFA obligatorio para administradores

- **Fecha:** 2026-11-29
- **PR corregida:** #167 (`fix/admin-mfa-required`, HEAD `7ef702d`)
- **Rama de corrección:** `fix/pr-167-mfa-policy` (stacked sobre `fix/admin-mfa-required`)
- **Base:** `f5c820c` (`main`)
- **Estado:** correcciones implementadas y verificadas; sin fusionar.

## 1. Resumen ejecutivo

La PR #167 aplicaba la política de MFA de `platform_admin` solo en `CurrentSession` y en
`/v1/auth/session`. Los flujos que resolvían la sesión por su cuenta —`/oauth2/authorize`,
el guard de permisos, el cambio de organización y el step-up— y la emisión OIDC —canje,
refresh y UserInfo— quedaban fuera. Además, la retirada de `platform_admin` no surtía
efecto por una caché en memoria y el bootstrap de entorno la reinsertaba.

Se corrigieron **NEOID-018, NEOID-019, NEOID-020, NEOID-021 y AUD-002**. La política se
centralizó en `neoid_authn::admin_mfa_requirement` y se aplica en todos los puntos que
resuelven sesión o emiten tokens. El refresh usa la evidencia actual de la sesión y
revoca familia y sesión cuando la política deja de cumplirse. El break-glass registra
host, entorno, motivo, `operation_id`, resultado y usuario afectado.

Quedan riesgos residuales documentados: la inscripción TOTP si la contraseña también
está comprometida, la rotación de refresh (#140), la carrera reset↔`verify_mfa` y la
ventana de access tokens validados offline. El auditor adversarial encontró que una
cookie robada podía inscribir un factor; se corrigió exigiendo la contraseña actual y
revocando sesiones al desactivar MFA o retirar el rol. El veredicto final se emite tras
la última revisión independiente.

## 2. Hallazgos y estado

### NEOID-018 — MFA de administradores eludible mediante OIDC

- **Gravedad:** Alta.
- **Estado anterior:** confirmado. `/oauth2/authorize` resolvía la sesión con
  `state.auth().session()` y solo aplicaba `ensure_enrollment` sobre flags de tenant;
  `issue_tokens` solo comprobaba `organizations.mfa_required`; el refresh usaba el
  `aal`/`amr` congelados de la familia. Un admin sin factor, con consentimiento previo y
  una organización sin MFA, obtenía código y tokens.
- **Causa raíz:** política duplicada e incompleta; las resoluciones directas de sesión no
  pasaban por la puerta global y OIDC no tenía una decisión única de admin.
- **Corrección:**
  - `crates/neoid-authn/src/service.rs`: `AdminMfaRequirement` y
    `admin_mfa_requirement(pool, identity, aal)` comprueban identidad activa,
    `platform_admins`, factor vigente y `aal`.
  - `crates/neoid-api/src/tenant.rs`: `enforce_admin_mfa` usa esa función y devuelve la
    decisión; se aplica en `CurrentSession`, `TenantScope`, `authz::authorize`,
    `/oauth2/authorize`, cambio de organización y step-up.
  - `crates/neoid-oidc/src/server/token.rs`: `issue_tokens` aplica la política global;
    `exchange_code`/`exchange_refresh` revocan sesión/familia al denegar; el refresh usa
    `aal`/`amr` actuales de la sesión; `verify_access_token` reevalúa la política para
    UserInfo.
  - La familia persiste `auth_time`, `amr` y `aal` al crearse.
- **Pruebas:**
  - `admin_without_factor_cannot_authorize_oidc`.
  - `admin_promotion_invalidates_existing_refresh_and_access_tokens`.
  - `admin_with_factor_completes_authorize_and_refresh`.
  - `admin_mfa_reset_invalidates_oidc_tokens`.
- **Estado final:** corregido para los flujos HTTP/OIDC cubiertos. Queda la ventana de
  access tokens ya firmados hasta su `exp` (10 min) y la carrera de rotación de refresh
  (#140), fuera del alcance de esta PR.

### NEOID-019 — Cambio de organización

- **Gravedad:** Media.
- **Estado anterior:** confirmado. `/v1/auth/organization` resolvía la sesión directamente
  y solo llamaba a `ensure_enrollment_complete`, que no consulta la política de admin.
  Un administrador restringido podía rotar la sesión a otra organización.
- **Corrección:** `switch_organization` aplica `enforce_admin_mfa` y exige
  `AdminMfaRequirement::None`; un admin sin factor recibe 403 y uno con factor y
  `aal=1` recibe `urn:neoid:step-up-required` sin cambiar el tenant. Las sesiones
  restringidas pueden listar y revocar sus propias sesiones; el resto sigue bloqueado.
- **Prueba:** `platform_admin_switch_requires_mfa_even_for_a_plain_tenant`.
- **Estado final:** corregido.

### NEOID-020 — Trazabilidad del break-glass

- **Gravedad:** Media.
- **Estado anterior:** `operator=cli`, usuario afectado, `mfa_was_enabled` y
  `revoked_sessions`; sin host, entorno, motivo, `operation_id` ni resultado.
- **Corrección:** `OperatorContext` y metadatos `operator`, `operator_identity_id: null`,
  `host`, `environment`, `reason`, `operation_id`, `result=completed`, `user_id`,
  `mfa_was_enabled` y `revoked_sessions`. El CLI acepta `--reason` y `--request-id`;
  el `request_id` se escribe en la columna de auditoría. No se inventa una identidad de
  operador: la CLI no tiene principal autenticado.
- **Prueba:** `operator_cli_reset_disables_mfa_and_audits_without_actor`, ampliada para
  verificar todos los campos; ejecución real del comando y consulta del evento.
- **Estado final:** corregido en el camino de éxito. Los intentos fallidos siguen
  devolviendo error al operador sin evento de denegación; queda como mejora separada.

### NEOID-021 — Sesiones anteriores a la política

- **Gravedad:** Media.
- **Estado anterior:** parcial. El test existente creaba la sesión con la política ya
  activa; no probaba una sesión previa a la promoción a admin.
- **Corrección:** la decisión se recalcula en cada petición. Se añadieron pruebas para
  sesión previa, usuario normal, revocación inmediata, reset y cambio de organización.
- **Pruebas:**
  - `platform_admin_policy_applies_to_sessions_created_before_it`.
  - `non_admin_is_unaffected_by_the_platform_admin_policy`.
  - `revoking_platform_admin_takes_effect_without_restart`.
  - `reset_invalidates_admin_sessions_and_requires_enrollment`.
- **Estado final:** corregido y cubierto.

### AUD-002 — Fuente de verdad de administradores

- **Gravedad:** Alta (revisión separada).
- **Estado anterior:** `AppState` guardaba una instantánea de todos los administradores y
  `is_admin` la consultaba antes de la BD; `ensure_admins` reinsertaba los IDs de entorno
  en cada arranque. Una revocación por API no surtía efecto hasta reiniciar (y el
  reinicio la deshacía).
- **Corrección:** se eliminó la caché; `is_admin` y `admin_status` consultan
  `platform_admins` en cada decisión. `ensure_admins` solo siembra cuando la tabla está
  vacía; después la tabla es la fuente de verdad. Los tests insertan la fila de admin
  real en lugar de usar un `HashSet` de test.
- **Pruebas:** `revoking_platform_admin_takes_effect_without_restart`,
  `revoking_platform_admin_revokes_existing_sessions` y
  `bootstrap_does_not_restore_a_revoked_platform_admin`.
- **Estado final:** corregido para la autorización, el bootstrap y las sesiones. Si se
  vacía toda la tabla, el siguiente arranque vuelve a sembrar `NEOID_ADMIN_IDENTITIES`;
  es la vía de recuperación documentada. Las familias de refresh quedan inutilizadas
  indirectamente al revocar la sesión; los roles de organización del usuario no se
  retiran, decisión de producto pendiente.

## 3. Hallazgos adicionales de la revisión

| ID | Hallazgo | Estado |
|---|---|---|
| OIDC167-03 | La familia de refresh no guardaba `auth_time`/`amr`/`aal` y degradaba los claims | Corregido: se persisten y el refresh usa la sesión actual |
| OIDC167-04 | UserInfo no reevaluaba la política de admin | Corregido en `verify_access_token` |
| OIDC167-05 | Una denegación en el canje dejaba familia/sesión vivas | Corregido: revocación al denegar |
| AUTH167-07 | Una sesión restringida no podía listar/revocar sus sesiones | Corregido: allowlist de `/v1/auth/sessions*` |
| B6 | Un flag de inscripción obsoleto bloqueaba el step-up | Corregido: al detectar factor se limpia el flag |
| AUTH167-08 | La reautenticación de contraseña para inscribir/desactivar MFA no tenía throttle | Corregido: `DbThrottle` de reautenticación por identidad y auditoría de fallo |
| DB167-05 | `set_admin(false)` borraba la fila antes de revocar sesiones | Corregido: revoca primero; si falla, el admin permanece y no se audita una revocación falsa |
| B3 | La inscripción TOTP desde una sesión solo-contraseña permitía al atacante registrar su factor | **Mitigado para cookie robada**: inscripción y confirmación exigen la contraseña actual. Residual si la contraseña está comprometida |
| DB167-04 | Carrera entre reset de MFA y `verify_mfa` puede crear una sesión posterior al barrido | **Riesgo residual, preexistente** |
| DB167-06 | Rotación de refresh no atómica | **Preexistente, #140** |
| B5 | `platform_auditor` (`platform.audit.read`) no está cubierto por la definición de admin | **Decisión de producto** |

## 4. Cambios principales

- `crates/neoid-authn/src/service.rs`: política única de admin, contexto de operador y
  metadatos de break-glass.
- `crates/neoid-api/src/{tenant,auth,oidc,authz,mfa,state}.rs`: puerta en todas las
  resoluciones directas y eliminación de la caché de administradores.
- `crates/neoid-oidc/src/server/token.rs`: política en emisión, refresh, UserInfo y
  revocación; persistencia del contexto de autenticación.
- `crates/neoid-admin/src/lib.rs`: bootstrap solo con tabla vacía.
- `crates/neoid-server/src/main.rs`: CLI `admin reset-mfa` con `--reason` y
  `--request-id`; sin precarga de administradores.
- `crates/neoid-api/src/mfa.rs`: inscripción/confirmación TOTP con contraseña actual;
  `disable_mfa` revoca sesiones.
- `crates/neoid-admin/src/lib.rs`: retirar `platform_admin` revoca sesiones; bootstrap
  solo con tabla vacía.
- `crates/neoid-authn/src/service.rs`: `platform.*` por rol de plataforma también exige
  MFA; contexto de break-glass; `disable_mfa` transaccional.
- Tests nuevos/ampliados en `mfa_api`, `oidc_api`, `tenant_switch_api`, `mfa_db`.
- Documentación: controles, threat model, perfil OIDC, eventos de auditoría, despliegue,
  AGENTS y CHANGELOG.

## 5. Pruebas ejecutadas

| Comprobación | Resultado |
|---|---|
| `cargo fmt --all --check` | OK |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | OK |
| `cargo test --workspace --all-features` | OK (unitarias) |
| PostgreSQL 17 desechable + `migrate` | OK |
| **117 pruebas de integración** de identity, organizations, api, authn, authz, email, oidc y server | **117 passed, 0 failed** |
| `neoid-server audit verify` tras la suite | `audit chain ok: 1174 events` |
| `cargo xtask check-arch` | OK |
| OpenAPI regenerado y comparado | Sin deriva |
| `node --test "web/test/**/*.test.mjs"` | 15 passed |
| CLI real `admin reset-mfa ... --reason ... --request-id ...` | OK; metadata completa verificada en `audit_events` |
| GitHub Actions de la PR #167 (`architecture`, `backend`, `dependencies`, `database`, `commits`, `web`, GitGuardian) | **pass** |

## 6. Pruebas no ejecutadas

- `cargo deny check` y `cargo audit`: no instalados en el entorno.
- `pnpm build` con `VITE_API_MODE=http VITE_BASE=/app/`: `pnpm` no instalado; el frontend
  no se modificó en esta corrección.
- Playwright/E2E, carga, fuzzing y conformidad OIDC externa.
- Pruebas de concurrencia reset↔`verify_mfa` y refresh doble; se documentan como
  residuales.
- El pipeline de GitHub se ejecutó al publicar la corrección en la PR #167 y pasó
  (`architecture`, `backend`, `dependencies`, `database`, `commits`, `web` y
  GitGuardian). No sustituye las pruebas de concurrencia ni el pentest.

## 7. Riesgos residuales y decisiones pendientes

1. **Inscripción TOTP con contraseña comprometida (B3):** la cookie robada ya no basta
   porque se exige la contraseña; si la contraseña también está comprometida, MFA no
   puede impedir que el atacante inscriba su factor. El break-glass debe acompañarse de
   cambio de contraseña y revisión de la cuenta.
2. **Rotación de refresh no atómica (DB167-06 / #140):** dos canjes concurrentes pueden
   emitir dos ramas. Debe corregirse antes de 1.0.
3. **Reset↔`verify_mfa` (DB167-04):** crear la sesión en la misma transacción que consume
   el challenge o usar una marca `mfa_reset_at`.
4. **Revocación de admin y tokens:** al retirar `platform_admin` no se revocan familias ni
   se añaden `jti`; el usuario pierde la autorización de admin en la siguiente petición,
   pero conserva tokens como usuario normal. Decidir si la retirada debe cerrar sesiones.
5. **`platform_auditor`:** la puerta solo mira `platform_admins`; un rol de plataforma con
   `platform.audit.read` queda fuera. Definir si es “administrador” a efectos de MFA.
6. **Access tokens offline:** un JWT ya emitido sigue válido hasta 10 min; no hay
   introspección RFC 7662.
7. **`auth_time`:** el código sigue usando el instante de emisión, no el de autenticación
   de la sesión; es deuda OIDC separada.
8. **Familias de refresh en reset:** la invalidación es indirecta por la sesión revocada;
   no se escribe `refresh_token_families.revoked_at` desde `neoid-authn` para respetar la
   frontera de módulos.

## 8. Revisión independiente

El revisor adversarial revisó el diff sin ejecutar pruebas propias. Veredicto final:
**PASS WITH FINDINGS**. Confirmó que una cookie robada ya no inscribe TOTP, que las
sesiones se revocan al desactivar MFA/retirar admin/reset y que OIDC, switch, guard y
`platform.*` aplican la política. No encontró un bypass remoto confirmado para operar
como administrador sin MFA.

Residuales que impiden un PASS limpio:

- Carrera `reset`/`disable` ↔ `verify_mfa`: una sesión `aal=2` puede crearse después del
  barrido y revive al reinscribir un factor (DB167-04).
- Contraseña/email comprometidos: el atacante puede inscribir su propio factor; el
  break-glass no rota la contraseña.
- El throttle de reautenticación es por identidad, no por IP; permite un DoS dirigido de
  inscripción/desactivación.
- `set_admin` no es atómico: si el `DELETE` falla tras revocar sesiones, el admin
  permanece sin evento.
- Rotación de refresh no atómica (#140) y access tokens validados offline hasta `exp`.
- Si se vacía `platform_admins`, el siguiente arranque re-siembra la variable de
  entorno; es recuperación documentada, pero un footgun de revocación.
- Faltan tests de `platform_auditor`, contraseña incorrecta en `confirm`, carrera
  reset/disable y bootstrap con tabla vacía.

## 9. Conclusión

La política de MFA de administradores ya no se limita a `/v1/*`: se aplica a OIDC
(authorize, canje, refresh y UserInfo), cambio de organización, guard de permisos y
sesiones previas. La revocación de administradores es efectiva sin reiniciar y el
break-glass es trazable. No se fusiona la PR; queda a la espera de revisión y de las
decisiones de producto anteriores.
