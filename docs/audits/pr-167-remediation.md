# Remediación de la PR #167 — MFA obligatorio para administradores

- **Fecha:** 2026-11-29
- **PR corregida:** #167 (`fix/admin-mfa-required`)
- **Rama de corrección:** `fix/pr-167-mfa-policy` (stacked sobre `fix/admin-mfa-required`)
- **HEAD revisado:** `e3b7b1f`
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

Tras las revisiones adversariales se corrigieron también la inscripción TOTP con cookie
robada, las carreras reset/disable↔`verify_mfa` y login↔cambio de contraseña, el
agotamiento del pool, la atomicidad de `set_admin` y del bootstrap, la rotación de
refresh, `auth_time` y el throttle de reautenticación. Quedan límites inherentes del
modelo: contraseña/email comprometidos, JWT validables offline hasta `exp`, throttle
compartido en NAT y break-glass sin rotación de contraseña.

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
  `platform_admins` en cada decisión. `ensure_admins` solo siembra en el primer
  bootstrap, marcado por `platform_admin_bootstrap` (migración `0025`); después la tabla
  es la fuente de verdad. Los tests insertan la fila de admin real en lugar de usar un
  `HashSet` de test.
- **Pruebas:** `revoking_platform_admin_takes_effect_without_restart`,
  `revoking_platform_admin_revokes_existing_sessions` y
  `bootstrap_does_not_restore_a_revoked_platform_admin`.
- **Estado final:** corregido para la autorización, el bootstrap y las sesiones. Vaciar
  `platform_admins` no vuelve a sembrar la variable; un re-seed deliberado exige borrar
  el marcador `platform_admin_bootstrap` y reiniciar. Las familias de refresh quedan
  inutilizadas indirectamente al revocar la sesión; los roles de organización del usuario
  no se retiran, decisión de producto pendiente.

## 3. Hallazgos adicionales de la revisión

| ID | Hallazgo | Estado |
|---|---|---|
| OIDC167-03 | La familia de refresh no guardaba `auth_time`/`amr`/`aal` y degradaba los claims | Corregido: se persisten y el refresh usa la sesión actual |
| OIDC167-04 | UserInfo no reevaluaba la política de admin | Corregido en `verify_access_token` |
| OIDC167-05 | Una denegación en el canje dejaba familia/sesión vivas | Corregido: revocación al denegar |
| AUTH167-07 | Una sesión restringida no podía listar/revocar sus sesiones | Corregido: allowlist de `/v1/auth/sessions*` |
| B6 | Un flag de inscripción obsoleto bloqueaba el step-up | Corregido: al detectar factor se limpia el flag |
| AUTH167-08 | La reautenticación de contraseña para inscribir/desactivar MFA no tenía throttle | Corregido: `DbThrottle` por identidad e IP, auditoría de fallo y test de bloqueo |
| DB167-05 | `set_admin(false)` no era atómico | Corregido: `DELETE` y revocación de sesiones en una única transacción |
| AUTH167-09 | El throttle de reautenticación usaba el centinela `unknown` y no contaba la IP | Corregido: la IP real llega hasta `verify_password`; umbral de cuenta e IP |
| DB167-07 | Vaciar `platform_admins` re-sembraba `NEOID_ADMIN_IDENTITIES` al reiniciar | Corregido: marcador `platform_admin_bootstrap` de siembra única |
| NEOID-025 | Check, verificación y contabilización del throttle de reautenticación eran pasos separados | Corregido: la identidad se bloquea con `FOR UPDATE` y check/verify/record usan la misma transacción; test de ráfaga concurrente |
| NEOID-025b | El login conservaba la misma carrera de throttle | Corregido: advisory lock por cuenta e IP y check/verify/record en la misma transacción; test de ráfaga de login |
| NEOID-025c | El throttle de MFA login y step-up tenía la misma carrera | Corregido: advisory lock por identidad e IP, check/verify/record en la transacción del challenge/factor |
| NEOID-025d | El contador por IP no se serializaba entre cuentas | Corregido: advisory lock por IP en login, reauth y MFA; orden cuenta → IP → identidad |
| NEOID-025e | La rama de email inexistente del login no tomaba el lock de IP | Corregido: también bloquea la IP antes del dummy hash; test de 40 emails desconocidos concurrentes |
| NEOID-025g | Los advisory locks usaban `hashtext` de 32 bits | Corregido: `hashtextextended(..., 0)` de 64 bits |
| NEOID-025f | `request_password_reset` tenía check/record no atómicos | Corregido: advisory locks de cuenta/IP y contabilización en la misma transacción; test de 20 solicitudes concurrentes |
| NEOID-026 | Eventos de auditoría críticos se descartaban con `.ok()` | Corregido: emisión de tokens/código y consentimiento fallan cerrados; denegaciones/revocaciones registran el error; `set_status` y `remove` auditan y revocan en transacción |
| NEOID-026b | `ServerError::Audit` se mapeaba a 422 con detalle interno | Corregido: 500 genérico en `oauth_api_error` |
| NEOID-026c | `set_status`/`remove` perdían la atribución del usuario objetivo | Corregido: `resource=identity_id` y metadata de estado |
| NEOID-026d | Auditoría de desactivar MFA, cambiar contraseña y reset seguía post-commit | Corregido: eventos dentro de la transacción; un fallo revierte la operación |
| NEOID-026e | Auditoría de éxito de login/MFA/step-up seguía post-commit | Corregido: `auth.login.succeeded`, `session.created` y `auth.mfa.verified` dentro de la transacción, incluido step-up |
| NEOID-026g | `confirm_password_reset` no invalidaba challenges MFA pendientes | Corregido: se consumen en la misma transacción que el reset |
| NEOID-026f | `confirm_password_reset` pedía otra conexión al pool bajo lock | Corregido: la política se resuelve antes de abrir la transacción |
| NEOID-027 | `.trim()` alteraba contraseñas en inscripción/confirmación MFA | Corregido: se usa el valor exacto; solo se rechaza la cadena vacía; tests con espacios iniciales/finales y solo espacios |
| NEOID-028 | El informe no coincidía con el HEAD real | Actualizado al HEAD final, con cifras y evidencias de esta ronda |
| B3 | La inscripción TOTP desde una sesión solo-contraseña permitía al atacante registrar su factor | **Mitigado para cookie robada**: inscripción y confirmación exigen la contraseña actual. Residual si la contraseña está comprometida |
| DB167-04 | Carrera entre reset de MFA y `verify_mfa` puede crear una sesión posterior al barrido | Corregido: `verify_mfa` mantiene un bloqueo compartido de la identidad y usa una sola conexión hasta insertar la sesión; reset/disable usan `FOR UPDATE` |
| DB167-08 | `verify_mfa` retenía una conexión y pedía otras, con riesgo de agotar el pool | Corregido: lock, consumo del challenge, comprobación de estado e inserción de sesión comparten una transacción |
| AUTH167-10 | `change_password` podía revocar sesiones mientras `verify_mfa` creaba otra | Corregido: bloqueo de identidad, invalidación de challenges y revocación en la misma transacción |
| AUTH167-11 | Dos cambios de contraseña concurrentes verificaban la misma contraseña antigua fuera del lock | Corregido: el hash se lee y verifica dentro de la transacción con `FOR UPDATE` |
| DB167-06 | Rotación de refresh no atómica | Corregido: claim condicional, gracia de 2 s para reintentos concurrentes, revocación de familia si falla la emisión, revalidación de sesión en canje y refresh antes de responder |
| AUTH167-12 | Un login en vuelo podía crear sesión después de `change_password` | Corregido: el login verifica la contraseña y crea challenge/sesión bajo el bloqueo compartido de identidad |
| AUTH167-13 | El throttle de reautenticación bloqueaba la cuenta globalmente | Corregido: cuenta por identidad y dirección, más un contador global con umbral alto para fuerza bruta distribuida |
| AUTH167-15 | Un contador solo por dirección permitía fuerza bruta distribuida | Corregido: contador global por identidad (100 fallos) además del contador por dirección |
| AUTH167-14 | `change_password` no tenía throttle | Corregido: mismo throttle de reautenticación por identidad y dirección |
| DB167-09 | La siembra del bootstrap y el marcador no eran atómicos | Corregido: lock de asesoría y una sola transacción; test con esquema aislado y tabla vacía |
| DB167-10 | La auditoría de `set_admin` iba después del commit y no retiraba roles de plataforma | Corregido: evento en la misma transacción y `DELETE FROM platform_role_assignments` |
| OIDC167-06 | `auth_time` usaba el instante de emisión del código | Corregido: columna `last_authenticated_at` (migración `0026`), independiente del consumo del step-up; se usa en código, canje, refresh y claims |
| B5 | `platform_auditor` (`platform.audit.read`) no está cubierto por la definición de admin | Corregido: la política incluye roles de plataforma con permisos `platform.*` y exige `roles.organization_id IS NULL` |

## 4. Cambios principales

- `crates/neoid-authn/src/service.rs`: política única de admin, contexto de operador y
  metadatos de break-glass.
- `crates/neoid-api/src/{tenant,auth,oidc,authz,mfa,state}.rs`: puerta en todas las
  resoluciones directas y eliminación de la caché de administradores.
- `crates/neoid-oidc/src/server/token.rs`: política en emisión, refresh atómico, UserInfo
  y revocación; persistencia del contexto de autenticación.
- `crates/neoid-oidc/src/server/authorize.rs` y `crates/neoid-authn/src/session.rs`:
  `auth_time` desde la sesión autenticada.
- `crates/neoid-admin/src/lib.rs`: bootstrap solo con tabla vacía.
- `crates/neoid-server/src/main.rs`: CLI `admin reset-mfa` con `--reason` y
  `--request-id`; sin precarga de administradores.
- `crates/neoid-api/src/mfa.rs`: inscripción/confirmación TOTP con contraseña actual y
  throttle por identidad + IP; `disable_mfa` revoca sesiones.
- `crates/neoid-admin/src/lib.rs`: retirar `platform_admin` borra la fila y los roles de
  plataforma, revoca sesiones y audita en una transacción; bootstrap con lock de asesoría
  y marcador de siembra única.
- `crates/neoid-authn/src/service.rs`: `platform.*` por rol de plataforma también exige
  MFA; contexto de break-glass; login, `disable_mfa`, `change_password`,
  `verify_password`, `confirm_password_reset` y `verify_mfa` transaccionales con bloqueo
  de identidad; advisory locks de cuenta e IP; throttle atómico por identidad, dirección y
  contador global; una sola conexión en `verify_mfa`; auditoría de éxito y de
  MFA/contraseña/reset dentro de la transacción.
- `crates/neoid-authn/src/mfa.rs`: throttle de MFA login y step-up con advisory locks y
  contabilización en la transacción del challenge/factor.
- `crates/neoid-authn/src/throttle.rs`: operaciones `check_in`, `record_failure_in` y
  `record_success_in` para ejecutar el limitador en la transacción del llamador.
- `crates/neoid-api/src/mfa.rs`: contraseñas sin `trim()`; solo se rechaza la cadena vacía.
- `crates/neoid-oidc/src/server/{token,authorize,revoke}.rs`: eventos críticos fallan
  cerrados; denegaciones y revocaciones registran el error sin silenciarlo. El canje
  revoca solo la familia que estaba creando; un fallo de emisión en refresh revoca familia y sesión.
- `crates/neoid-api/src/{oidc,audit}.rs`: `ServerError::Audit` se mapea a 500 sin filtrar
  detalles; la exportación de auditoría registra el fallo en vez de silenciarlo.
- `migrations/0025_platform_admin_bootstrap.sql`: marcador de siembra única.
- Tests nuevos/ampliados en `mfa_api`, `oidc_api`, `tenant_switch_api`, `mfa_db`.
- Documentación: controles, threat model, perfil OIDC, eventos de auditoría, despliegue,
  AGENTS y CHANGELOG.

## 5. Pruebas ejecutadas

| Comprobación | Resultado |
|---|---|
| `cargo fmt --all --check` | OK |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | OK |
| `cargo test --workspace --all-features` | **101 pruebas no ignoradas (90 unitarias + 11 de integración), 0 failed** |
| PostgreSQL 17 desechable + `migrate` (incluye `0025` y `0026`) | OK |
| **135 pruebas de integración** de identity, organizations, api, authn, authz, email, oidc y server | **135 passed, 0 failed** |
| `neoid-server audit verify` tras la suite | `audit chain ok: 622 events` |
| `cargo xtask check-arch` | OK |
| OpenAPI regenerado y comparado | Sin deriva |
| `node --test "web/test/**/*.test.mjs"` | 15 passed |
| CLI real `admin reset-mfa ... --reason ... --request-id ...` | OK; metadata completa verificada en `audit_events` |
| `session_creation_waits_for_the_identity_lock` | OK: `verify_mfa` espera al `FOR UPDATE` de reset/disable |
| `concurrent_verify_mfa_does_not_exhaust_the_pool` | OK: dos `verify_mfa` concurrentes con un pool de dos conexiones |
| `concurrent_password_changes_accept_only_one_old_password` | OK: dos cambios con la contraseña antigua; solo uno gana |
| `login_waits_for_a_password_change_lock` | OK: el login espera y la contraseña antigua falla |
| `concurrent_refresh_allows_one_rotation_and_revokes_reuse` | OK: solo una rotación; el perdedor revoca la familia |
| `authorization_code_uses_session_auth_time` | OK: `auth_time` coincide con la sesión |
| `bootstrap_marker_prevents_reseeding_an_empty_table` | OK: esquema aislado, tabla vacía y marcador |
| `revoking_platform_admin_revokes_existing_sessions` | OK: roles de plataforma y auditoría en la transacción |
| `reauthentication_throttle_is_per_address` / `password_change_attempts_are_throttled` | OK: el bloqueo no cruza direcciones |
| `distributed_reauthentication_is_globally_throttled` | OK: 100 fallos desde IPs distintas bloquean la cuenta |
| `concurrent_reauth_burst_cannot_exceed_the_threshold` | OK: 20 intentos concurrentes no superan el umbral |
| `concurrent_login_burst_cannot_exceed_the_threshold` | OK: 20 logins concurrentes no superan el umbral |
| `concurrent_password_reset_requests_are_throttled` | OK: 20 solicitudes concurrentes generan un solo token de reset |
| `unknown_email_burst_cannot_exceed_the_ip_threshold` | OK: 40 emails desconocidos concurrentes quedan frenados por el throttle de IP |
| `mfa_reauthentication_does_not_trim_passwords` / `spaces_only_passwords_are_not_treated_as_empty` | OK: espacios iniciales/finales y solo espacios se respetan |
| `token_issuance_fails_closed_when_the_audit_fails` | OK: fallo de auditoría → 500, familia del canje revocada y otras familias intactas |
| `platform_auditor_roles_require_mfa` | OK: rol `platform_auditor` sin factor recibe 403 |
| Confirmación TOTP con contraseña incorrecta | 401, sin activar el factor |
| GitHub Actions de la PR #167 (`architecture`, `backend`, `dependencies`, `database`, `commits`, `web`, GitGuardian) | **pass** |

## 6. Pruebas no ejecutadas

- `cargo deny check` y `cargo audit`: no instalados en el entorno.
- `pnpm build` con `VITE_API_MODE=http VITE_BASE=/app/`: `pnpm` no instalado; el frontend
  no se modificó en esta corrección.
- Playwright/E2E, carga, fuzzing y conformidad OIDC externa.
- Pruebas de carga, fuzzing y pentest.
- El pipeline de GitHub se ejecutó al publicar la corrección en la PR #167 y pasó
  (`architecture`, `backend`, `dependencies`, `database`, `commits`, `web` y
  GitGuardian). No sustituye las pruebas de concurrencia ni el pentest.

## 7. Riesgos residuales y decisiones pendientes

1. **Contraseña/email comprometidos (B3):** la cookie robada ya no basta porque se exige
   la contraseña; si la contraseña también está comprometida, MFA no puede impedir que el
   atacante inscriba su factor. Es un límite del modelo contraseña + TOTP. Mitigación
   operativa: cambio de contraseña, revisión de sesiones y aviso al usuario.
2. **Access tokens JWT offline:** un token ya firmado es válido hasta su `exp` (10 min por
   defecto) para un recurso que solo compruebe la firma. UserInfo comprueba revocación,
   sesión y política; un validador offline no. Eliminarlo exige introspección opaca o
   validación online en todos los recursos, decisión de arquitectura fuera de esta PR.
3. **Throttle de reautenticación:** hay contador por identidad+dirección y un contador
   global por identidad con umbral 100. Un atacante en la misma IP/NAT que la víctima aún
   puede provocar un bloqueo temporal; el umbral global también permite un DoS tras 100
   fallos distribuidos. Es un compromiso entre disponibilidad y fuerza bruta.
4. **Refresh, gracia de concurrencia y revocación:** un reintento concurrente dentro de
   2 s se rechaza sin revocar la familia; un token robado usado dentro de esa ventana
   tampoco dispara reuse, que es el coste de no cerrar sesiones por reintentos de red. Si
   la sesión se revoca después de la revalidación final, el access token ya emitido sigue
   válido offline hasta `exp`; UserInfo lo rechaza. Es un límite del JWT offline.
5. **Break-glass sin cambio de contraseña:** `admin reset-mfa` no rota la contraseña. Si el
   reset responde a un compromiso, el operador debe cambiarla por otro canal. Añadir un
   comando de contraseña es una decisión de producto separada.
6. **Re-seed del bootstrap:** exige borrar `platform_admin_bootstrap`; está documentado y
   protegido por lock, pero es una operación manual con acceso a BD.
7. **Auditoría de fallos best-effort:** los eventos de denegación se registran después de
   la decisión y solo se loguea un fallo de auditoría; no revierten la denegación. Los
   eventos de éxito críticos sí son transaccionales.
8. **Orden de locks con auditoría:** `set_status`/`remove`/`set_admin` bloquean la
   identidad objetivo y después la cadena de auditoría toma el advisory de la cadena y la
   FK del actor. Dos administradores que se degradan mutuamente pueden provocar un
   deadlock detectado por PostgreSQL (500 en una de las dos operaciones); no hay reintento
   automático. Es un límite estructural conocido.
9. **Ocupación del pool:** el bloqueo de identidad se mantiene durante Argon2. Con el pool
   por defecto, una ráfaga contra una identidad puede ocupar conexiones hasta que el
   throttle bloquea; está acotado por el umbral y no permite saltarse la autenticación.

## 8. Revisión independiente

El revisor adversarial revisó el diff sin ejecutar pruebas propias. La primera revisión
encontró la cookie robada para inscribir TOTP y la ausencia de revocación; la segunda, el
agotamiento del pool y la carrera de `change_password`; la tercera confirmó el cierre de
ambas. Tras esa revisión se corrigieron además el login en vuelo, la rotación de refresh,
`auth_time`, la auditoría de `set_admin` y el bootstrap.

No se encontró un bypass remoto confirmado para operar como administrador sin MFA. Los
residuales que quedan son límites inherentes del modelo (contraseña/email comprometidos,
JWT offline, throttle en NAT y break-glass sin rotación de contraseña), no fallos de la
puerta de MFA. El veredicto histórico de la última revisión fue **PASS WITH FINDINGS**;
la sección 7 refleja el estado final.

## 9. Conclusión

La política de MFA de administradores ya no se limita a `/v1/*`: se aplica a OIDC
(authorize, canje, refresh y UserInfo), cambio de organización, guard de permisos y
sesiones previas. La revocación de administradores es efectiva sin reiniciar y el
break-glass es trazable. No se fusiona la PR; queda a la espera de revisión y de las
decisiones de producto anteriores.
