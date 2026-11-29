# Remediación de las PR #136–#139

- **Fecha:** 2026-11-29
- **Alcance:** NEOID-009 (bypass de MFA en `TenantScope`), NEOID-010
  (campos cifrados vacíos), NEOID-011 (códigos de recuperación en el frontend),
  NEOID-012 (reset MFA no atómico) y el fallo de cadena de auditoría en CI.
- **Estado:** correcciones implementadas en la pila de PRs; no fusionadas.

## 1. Resumen ejecutivo

Los cuatro hallazgos están corregidos y cubiertos con pruebas. El fallo común de
CI se reprodujo de forma determinista y su causa raíz era distinta de una carrera:
`audit_events.actor_identity_id` y `organization_id` tenían `ON DELETE SET NULL`;
borrar una identidad u organización reescribía eventos ya hasheados y rompía
`audit verify`. La migración `0024` elimina esas FK mutables y la suite completa
vuelve a verificar la cadena.

La revisión independiente encontró además un fallo crítico en el formato heredado
de correo: v1 se cifró **sin AAD**, pero el código usaba el AAD v2. Está corregido
y cubierto con una prueba que cifra con el formato v1 real.

Quedan riesgos de diseño fuera del alcance inmediato: el step-up de un
administrador sin factor es un no-op (aceptado por el threat model, que considera
al platform admin root) y la política `mfa_required` no se reevaluaba al cambiar
de organización. Ambas quedan resueltas o documentadas en
[mfa-tenant-switch-remediation.md](mfa-tenant-switch-remediation.md).

## 2. Estado inicial

| ID | Hallazgo | Estado inicial |
|---|---|---|
| NEOID-009 | `TenantScope`, el guard de permisos, `/oauth2/authorize`, `switch_organization` y `step_up` no aplicaban `mfa_enrollment_required` | CONFIRMADO |
| NEOID-010 | Pares de correo con ciphertext `NULL` conservaban versiones antiguas; `check_key_versions` las exigía y bloqueaba el arranque tras retirar la clave anterior | CONFIRMADO |
| NEOID-011 | `LoginScreen` descartaba el `string[]` de `confirmMfaEnrollment` y llamaba `onAuthenticated()` sin mostrar los códigos | CONFIRMADO |
| NEOID-012 | `reset_mfa` desactivaba MFA, revocaba sesiones y auditaba en transacciones separadas; la auditoría era best-effort y el handler devolvía 204 igualmente | CONFIRMADO |
| CI | `audit chain is broken at event 55` | CONFIRMADO por FK mutable |

## 3. Causa raíz confirmada

### CI

`migrations/0005_audit_events.sql` declaraba:

```sql
actor_identity_id uuid REFERENCES identities (id) ON DELETE SET NULL,
organization_id   uuid REFERENCES organizations (id) ON DELETE SET NULL
```

El hash de cada evento incluye esos UUID. Al borrar la identidad ú objetivo,
PostgreSQL los cambiaba a `NULL`, el hash almacenado dejaba de coincidir y
`verify_chain` fallaba. La prueba `administrator_can_reset_another_users_mfa`
borraba la identidad objetivo después de generar eventos. No era una carrera de
`append` ni un problema del mutex de tests.

### Correo v1

El formato legado cifraba con `cipher.encrypt(nonce, value)`, sin AAD. El código
nuevo pasaba siempre `b"neoid.email.password.v2"`/`oauth2.v2`, por lo que toda
fila v1 existente fallaba al descifrar. Los tests “legacy” también usaban el AAD
nuevo y ocultaban el defecto.

## 4. Solución aplicada

### NEOID-009 — puerta única de inscripción

- `crates/neoid-api/src/tenant.rs`: `session_from_parts`, `ensure_enrollment` y
  `ensure_enrollment_complete`; `CurrentSession` y `TenantScope` los usan.
- `crates/neoid-api/src/authz.rs`: el middleware de permisos aplica la puerta.
- `crates/neoid-api/src/oidc.rs`: `/oauth2/authorize` la aplica antes de emitir
  códigos.
- `crates/neoid-api/src/auth.rs` y `mfa.rs`: `switch_organization` y `step_up`
  comprueban la sesión antes de actuar.
- La lista permitida es exacta: sesión, logout, estado MFA y enrollment.

### NEOID-010 — pares vacíos

- `check_key_versions` solo consulta versiones cuando el ciphertext no es `NULL`.
- `reencrypt_credentials` normaliza las versiones de pares vacíos a la generación
  y formato destino.
- El arranque ya no exige la clave anterior por un par `NULL`.

### NEOID-011 — recovery codes

- Nuevo `web/src/RecoveryCodes.tsx`: panel reutilizable con todos los códigos,
  aviso, copia, descarga, checkbox de confirmación y `beforeunload`.
- `LoginScreen` conserva los códigos en estado, no llama `onAuthenticated` hasta
  la confirmación explícita, maneja respuesta vacía (`codes-missing`) y reconcilia
  un fallo de red con `mfaStatus()`.
- `MfaSettings` reutiliza el panel; ya no hay diálogo descartable con códigos.
- `AdminUsers` bloquea el auto-reset y el LoginScreen ofrece logout cuando la
  inscripción es obligatoria (evita el bloqueo multi-dispositivo).

### NEOID-012 — reset atómico

- `MfaService::disable_in`, `SessionService::revoke_all_in` y
  `AuditService::record_allowed_with_metadata_in` aceptan una transacción.
- `AuthnService::reset_mfa(actor, target, request_id)` bloquea la identidad,
  comprueba que existe, rechaza el auto-reset, desactiva MFA, borra recovery
  codes/challenges, revoca todas las sesiones y escribe el evento en la misma
  transacción. El correo se envía después del commit.
- El handler ya no audita por separado ni devuelve 204 ante un fallo.

### CI

- `migrations/0024_audit_immutable_references.sql` elimina las FK mutables.
- `audit_chain.rs` serializa sus escenarios y añade pruebas de borrado de
  identidad/organización y de ausencia de FK.
- La rotación ahora verifica los tres almacenes antes de auditar `completed`,
  porque `SKIP LOCKED` puede dejar una fila para una pasada posterior.

## 5. Archivos principales modificados

- `crates/neoid-api/src/{tenant,authz,oidc,auth,mfa,admin}.rs`
- `crates/neoid-api/tests/{mfa_api,audit_chain}.rs`
- `crates/neoid-audit/src/lib.rs`
- `crates/neoid-authn/src/{mfa,service,session}.rs`
- `crates/neoid-authn/tests/mfa_db.rs`
- `crates/neoid-email/src/lib.rs` y tests de rotación
- `crates/neoid-server/src/main.rs`
- `migrations/0024_audit_immutable_references.sql`
- `web/src/{RecoveryCodes.tsx,auth/LoginScreen.tsx,account/MfaSettings.tsx,admin/AdminUsers.tsx}`
- `web/test/{app.test.mjs,recovery-codes.test.mjs}`
- Documentación: ADR-0018, deployment, controls, threat model, audit events,
  data model, CHANGELOG y AGENTS.

## 6. Pruebas añadidas y ejecutadas

| Comprobación | Resultado |
|---|---|
| `cargo fmt --all --check` | OK |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | OK |
| `cargo test --workspace --all-features` | OK |
| Suite de integración de 6 paquetes contra PostgreSQL (`neoid_ci7`) | OK |
| `audit verify` tras la suite | `audit chain ok: 252 events` |
| `audit verify` tras `mfa_db` (que borra identidades) | `audit chain ok: 310 events` |
| `mfa_db` (incluye reset atómico, rollback por auditoría/revocación y enrollment transaccional) | 13 passed |
| `mfa_api` (gate, 403/404/409/204, reset) | 6 passed |
| `audit_chain` (tamper, concurrencia, borrado de identidad/organización, FK) | 5 passed |
| `neoid-email` legacy v1 (AAD vacío) y recifrado | OK |
| `tsc -p web/tsconfig.json --noEmit` en #137 | OK |
| `node --test web/test/**/*.test.mjs` en #137 | 13 passed |
| `VITE_API_MODE=http VITE_BASE=/app/ vite build` en #137 | OK |

No se ejecutaron `cargo deny` ni `cargo audit` porque no están instalados en el
entorno. No se modificó `main` ni se fusionó ninguna PR.

## 7. Revisión independiente

La segunda ronda encontró y se corrigió:

- **Email v1 sin AAD** (crítico): corregido con AAD dependiente de
  `crypto_version` y tests con el formato legado real.
- **`confirm_mfa_enrollment_for_session` no atómico**: ahora confirma factor,
  códigos, sesión y evento en una transacción y comprueba `rows_affected`.
- **`SKIP LOCKED` con salida temprana**: el comando verifica los tres almacenes
  antes de declarar éxito.
- **UI sin salida en multi-dispositivo**: botón de logout en la inscripción.
- **Metadatos de auditoría**: `resource` es el id del usuario objetivo.

Riesgos aceptados o pendientes:

| Riesgo | Estado | Motivo |
|---|---|---|
| Step-up no-op para admin sin factor | Aceptado | El threat model considera al platform admin root por diseño; cambiarlo afecta a todas las operaciones administrativas |
| `mfa_required` no se reevalúa al cambiar de organización/aceptar invitación | Corregido en la remediación siguiente | Política evaluada por organización en `TenantScope`, guard, OIDC y cambio de organización; ver `mfa-tenant-switch-remediation.md` |
| Navegación SPA dentro de la cuenta pierde códigos no confirmados | Mitigado | Se añade regeneración self-service con step-up; el panel sigue sin sobrevivir a la navegación, pero ya no es la única salida |
| Bypass latente por extensión `CurrentIdentity` | Corregido | Los extractores ya no aceptan la identidad inyectada; los tests usan sesiones reales |
| Triple validación de sesión por request | Parcial | El cambio de organización valida dos veces y el guard/extractor siguen resolviendo por separado; es rendimiento, no seguridad |
| `/oauth2/authorize` pendiente devuelve 403 JSON | Pendiente | Debería redirigir con `access_denied` |
| Reset MFA sin diálogo de confirmación en la UI | Pendiente | Patrón preexistente; el botón está en el detalle del usuario |
| `check_key_versions` no descifra una muestra | Pendiente | `keys verify` es la puerta documentada; OIDC descifra al arrancar |

## 8. Estado de las PRs

| PR | Rama | Base | Estado |
|---|---|---|---|
| #136 | `pr/01-backend-security` | `main` | Abierta, sin fusionar |
| #137 | `pr/02-web-mfa` | `pr/01-backend-security` | Abierta, sin fusionar |
| #138 | `pr/03-docs` | `pr/01-backend-security` | Abierta, sin fusionar |
| #139 | `pr/04-audit` | `pr/03-docs` | Abierta, sin fusionar |

La pila conserva sus dependencias. Las ramas #137, #138 y #139 se
reconstruyeron sobre la punta de #136 para que el job `commits` solo vea commits
propios de cada PR; el árbol final es idéntico al revisado antes de la
reconstrucción.

## 9. Commits relevantes

- #136: `51ce14e` tests de cadena, `83b8b95` gate MFA y reset atómico,
  `ca3647a` pares vacíos, `2de5eb4` OpenAPI, `6a5d86d` AAD v1 de correo,
  `5148d55` enrollment transaccional, `ff114f6` verificación final de rotación.
- #137: `5a5cd5c` inscripción obligatoria y reset administrativo,
  `be24b05` códigos antes de terminar, `3bb1b26` logout en inscripción.
- #138: `6ccc42b` versionado de clave, pasarela MFA, reset atómico, pares
  vacíos, AAD v1 y convención de commits.
- #139: este informe.

## 10. Recomendaciones para pre-release

1. Fusionar en orden #136 → #137/#138 → #139 y ejecutar la suite completa en
   `main`.
2. Añadir un test HTTP de `/oauth2/authorize` con sesión pendiente y un test de
   `mfa_required` al aceptar una invitación y al mover una membresía, además de
   los escenarios ya cubiertos en `mfa-tenant-switch-remediation.md`.
3. Implementar regeneración self-service de recovery codes con step-up para
   cerrar el riesgo de pérdida tras una recarga o navegación SPA.
4. Decidir si los platform admins deben tener MFA obligatorio; si no, documentar
   formalmente que el step-up es no-op para ellos.
5. Añadir `cargo deny`/`cargo audit` al entorno local y mantener el gate de CI.
6. Revisar la retención de eventos de auditoría y el procedimiento para cadenas
   ya rotas antes de 0024.
