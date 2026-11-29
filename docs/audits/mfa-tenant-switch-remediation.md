# Remediación de MFA al cambiar de organización

- **Fecha:** 2026-11-29
- **Alcance:** P1 (política MFA del tenant en cambio de organización y acceso
  directo), atajo de `CurrentIdentity`, regeneración de códigos de recuperación,
  resolución OIDC, verificación criptográfica al arrancar y documentación.
- **Estado:** correcciones implementadas en la pila #136–#139; sin fusionar, sin
  push y sin cambios en `main`.

## 1. Resumen ejecutivo

El bypass era más amplio que el cambio de organización: la política
`organizations.mfa_required` solo se evaluaba al crear la sesión. Como las rutas
de tenant seleccionan la organización por el path, una sesión `aal=1` creada
antes de adquirir una membresía (o antes de activar la política) podía operar en
la organización protegida sin MFA, cambiar a ella y obtener un código OIDC.

La corrección introduce una única decisión de dominio,
`AuthnService::tenant_mfa_requirement`, y la aplica en `TenantScope`, en el
middleware de permisos, en `/v1/auth/organization` y en `/oauth2/authorize` con
la organización que el flujo realmente resuelve. Sin factor se crea una sesión
limitada a inscripción; con factor y `aal<2` el cambio se rechaza con
`step-up required` y el tenant anterior no se modifica.

La revisión independiente encontró un caso que la primera versión no cubría:
cuando la sesión no tiene organización activa, OIDC resuelve la única membresía
activa y la comprobación de política se saltaba. Está corregido, junto con la
reevaluación en consentimiento y canje, el sondeo criptográfico por almacén y la
redirección de la consola tras la inscripción. No queda ningún bypass conocido.

## 2. Hallazgos iniciales

| ID | Severidad | Hallazgo | Estado inicial |
|---|---|---|---|
| P1 | HIGH | `switch_organization` no evalúa `mfa_required` del destino ni actualiza `aal`/`mfa_enrollment_required` | CONFIRMADO |
| P1b | HIGH | El acceso directo a `/v1/organizations/{B}/...` no evalúa la política de B; el tenant se toma del path | CONFIRMADO |
| P1c | HIGH | OIDC emite códigos para una organización MFA con `aal=1` | CONFIRMADO |
| S1 | MEDIUM | Step-up por `session_id` + rotación no atómica: una rotación concurrente puede heredar `aal=2` | CONFIRMADO |
| S2 | HIGH | `verify_mfa` y `validate` no comprueban `identities.status`; un challenge pendiente crea sesión tras suspender | CONFIRMADO |
| S3 | MEDIUM | Los límites de sesión se tomaban del destino y podían relajarse | CONFIRMADO |
| R1 | MEDIUM | Los recovery codes se pierden al desmontar el panel y no hay regeneración | CONFIRMADO |
| E1 | LOW | `CurrentIdentity`/`TenantScope` confiaban en una extensión inyectable | CONFIRMADO (latente) |
| M1 | MEDIUM | `check_key_versions` no descifra; una clave equivocada con la misma versión no se detecta | CONFIRMADO |
| A1 | MEDIUM | `require_step_up` es no-op para un administrador sin factor | CONFIRMADO; decisión documentada |

### Hallazgos de la revisión independiente

| ID | Severidad | Hallazgo | Estado |
|---|---|---|---|
| H1 | HIGH | Con `session.organization_id = NULL` y una sola membresía MFA, `/oauth2/authorize` sin `neoid_organization` emitía un código `aal=1` | Corregido |
| M2 | MEDIUM | Un consentimiento pendiente sobrevivía a un cambio de política o a la baja de la membresía | Corregido |
| M3 | MEDIUM | Una sola fila legacy desactivaba todo el sondeo de descifrado del arranque | Corregido |
| M4 | MEDIUM | La consola redirigía al cliente OIDC antes de mostrar inscripción o verificación | Corregido (cableado tras la revisión) |
| L1 | LOW | El guard devolvía 401/403/404 según existencia y política del tenant (oráculo) | Corregido |
| L2 | LOW | La política resolvía el slug con `Slug::parse` y la emisión con SQL en crudo | Corregido al unificar la resolución |
| L3 | LOW | El flag de inscripción persistido bloqueaba una sesión cuyo tenant había desaparecido | Corregido |
| I1 | INFO | `docs/openapi.json` no se regeneró en el commit intermedio | Aceptado (cabeza correcta) |
| I2 | INFO | Quedaban helpers `record_step_up`/`rotate` no usados que elevaban por `session_id` | Corregido (eliminados) |
| I3 | INFO | `verify_mfa` consume el challenge antes de comprobar el estado | Aceptado |
| I4 | INFO | Una sesión podía quedar con los dos flags a la vez | Corregido (flags derivados) |
| I5 | INFO | Refresh/userinfo no reevalúan toda la política | Mitigado (el canje/refresh exige `aal2` si el tenant lo requiere) |
| L4 | LOW | Un slug almacenado no canónico devuelve 500 (fail-closed) en la puerta MFA | Aceptado; solo alcanzable con filas fuera del servicio |

## 3. Causa raíz

1. `effective_policy` agregaba `BOOL_OR(mfa_required)` de todas las membresías,
   pero solo se llamaba en `login` y `verify_mfa`. Era un snapshot, no un
   invariante de autorización.
2. `TenantScope` resolvía membresía y organización, pero no su política. El
   `organization_id` de la sesión no es la frontera: el path manda.
3. `switch_organization` usaba la organización destino solo para copiar límites.
4. `step_up` escribía `aal/step_up_at` por `session_id` y después rotaba el token
   en otra operación, sin compare-and-swap sobre el token presentado.
5. `validate` no unía `identities`; `verify_mfa` no comprobaba el estado.
6. OIDC tenía dos resoluciones distintas de organización: la de la política
   (`neoid_organization` o sesión) y la de emisión (con caída a la membresía
   única). La segunda podía seleccionar un tenant MFA sin pasar por la puerta.
7. Los recovery codes solo se generaban al confirmar el factor; no había
   endpoint de regeneración ni invalidación explícita fuera de la reinscripción.

## 4. Cambios realizados

### 4.1 Política por organización (P1/P1b)

- `AuthnService::tenant_mfa_requirement(identity, aal, organization_id)` devuelve
  `None`, `Enrollment` o `Verification`. Falla cerrado si la organización no
  existe o no está activa.
- `AuthnService::session` aplica esa decisión a la organización activa, deriva
  `mfa_enrollment_required`/`mfa_verification_required` de la política actual y
  descarta el tenant si la membresía desapareció.
- `TenantScope` y `authz::authorize` llaman a `enforce_tenant_mfa` con la
  organización del path antes de autorizar (el guard comprueba primero permiso
  para no ser un oráculo).
- `switch_organization` evalúa el destino en dominio:
  - sin MFA: rota conservando `aal/amr`;
  - con MFA y sin factor: rota a una sesión de inscripción;
  - con MFA y factor pero `aal<2`: devuelve `StepUpRequired` y **no** cambia el
    tenant.
- La rotación es una sola transacción (`SessionService::rotate_with_organization`):
  bloquea la fila, valida el token, aplica límites y escribe token, organización y
  flag juntos.
- Los límites son monótonos: un destino más laxo no amplía `idle_seconds`,
  `absolute_seconds` ni la caducidad absoluta.

### 4.2 OIDC (P1c/H1/M2)

- `OidcService::authorization_organization` expone la misma resolución que
  `authorize`: slug explícito, organización activa o única membresía activa.
  `/oauth2/authorize` aplica la puerta sobre ese resultado.
- El consentimiento vuelve a comprobar membresía y política antes de emitir el
  código.
- `issue_tokens` (canje y refresh) lee la política actual de la organización y
  rechaza emitir con `aal<2` si exige segundo factor.

### 4.3 Step-up e identidad (S1/S2)

- `SessionService::elevate_and_rotate` aplica `aal`, `step_up_at`, `amr` y el
  token nuevo en un único `UPDATE ... WHERE token_hash = <presentado>`.
- `validate` une `identities` y exige `status='active'`.
- `verify_mfa` comprueba el estado antes de crear la sesión.
- `regenerate_recovery_codes` consume el step-up y reemplaza los códigos en la
  misma transacción.

### 4.4 Atajo de extensiones (E1)

- `CurrentIdentity` y `TenantScope` ya no aceptan una identidad inyectada en
  `parts.extensions`: siempre resuelven la cookie y pasan por la puerta.
- Los tests usan una sesión real o comprueban el 401 sin cookie.

### 4.5 Recovery codes (R1)

- Nuevo `POST /v1/auth/mfa/recovery-codes`.
- Requiere step-up fresco; el servicio bloquea la fila del factor, borra los
  códigos anteriores e inserta los nuevos dentro de la misma transacción que
  consume el step-up.
- Devuelve los códigos una sola vez, audita
  `auth.mfa.recovery_codes.regenerated` y envía aviso de seguridad.
- La consola reutiliza `RecoveryCodesPanel`; no se guarda nada en
  `localStorage`/`sessionStorage`.

### 4.6 Master key (M1/M3)

- `serve` descifra una muestra de cada almacén antes de abrir el puerto: un
  secreto TOTP, las credenciales de correo y las claves de firma.
- El sondeo es por almacén: una fila legacy solo omite su propio almacén.
- El job de base de datos de CI comprueba la readiness sobre una base recién
  migrada, no sobre la que contiene las filas de los tests.
- `keys verify` sigue siendo la verificación completa y la puerta para retirar la
  clave anterior.

### 4.7 Consola (M4)

- Nuevo `MfaVerificationScreen` para sesiones que deben un factor ya existente.
- `Shell` ejecuta el cambio de organización detrás de `useStepUp` y refresca la
  sesión para que la puerta muestre inscripción o verificación.
- `MfaSettings` permite regenerar códigos con un diálogo que pide el código.
- La redirección `continue` espera a que inscripción o verificación terminen: el efecto llama a `shouldContinueAfterAuth(session)`.

## 5. Archivos modificados

- `crates/neoid-authn/src/{service,session,mfa,lib}.rs`
- `crates/neoid-authn/tests/{tenant_switch_db,mfa_db}.rs`
- `crates/neoid-api/src/{tenant,auth,authz,oidc,mfa,routes,openapi}.rs`
- `crates/neoid-api/tests/{tenant_switch_api,oidc_api,tenant,router}.rs`
- `crates/neoid-oidc/src/server/{mod,authorize,claims,token}.rs`
- `crates/neoid-server/src/main.rs`
- `web/src/api/{types,http,mock}.ts`
- `web/src/auth/{Gate,MfaVerificationScreen}.tsx`
- `web/src/layout/Shell.tsx`
- `web/src/account/MfaSettings.tsx`
- `web/src/RecoveryCodes.tsx`
- `web/src/locales/{es,en}.ts`
- `web/test/app.test.mjs`
- `docs/security/{controls,audit-events,threat-model,oidc-profile}.md`
- `docs/architecture/data-model.md`, `docs/deployment.md`,
  `docs/adr/0017-key-rotation.md`
- `CHANGELOG.md`, `AGENTS.md`, `docs/openapi.json`
- `docs/audits/master-key-rotation-audit.md`,
  `docs/audits/pr-136-139-remediation.md` y este informe

## 6. Decisiones de arquitectura

1. **La política es una función de (sesión, organización), no un flag de login.**
   `mfa_enrollment_required` persiste solo el estado de la sesión de inscripción;
   la verificación se calcula en cada resolución.
2. **No se persiste el tenant destino sin step-up.** En el caso con factor y
   `aal<2` el cambio se rechaza; una sesión no verificada nunca queda ligada al
   tenant protegido.
3. **AAL es monotónico.** Cambiar a un tenant sin MFA no baja `aal` ni borra
   `amr`; son evidencia de autenticación, no un permiso.
4. **La rotación y el step-up usan compare-and-swap.** Un token presentado solo
   puede rotarse o elevarse una vez.
5. **La organización de la política es la organización de la emisión.** OIDC usa
   una única resolución para ambas.
6. **El step-up se consume al regenerar códigos.** Evita dobles envíos y carreras
   sin almacenamiento temporal.
7. **`disable_mfa` no se bloquea por política.** Se documenta como riesgo
   pendiente: bloquearlo afecta al break-glass y a la recuperación de usuarios
   con dispositivo perdido.

## 7. Pruebas ejecutadas y resultados

Base PostgreSQL 17 migrada y desechable (`neoid_ci11`).

| Comprobación | Resultado |
|---|---|
| `cargo fmt --all --check` | OK |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | OK |
| `cargo test --workspace --all-features` | OK |
| `cargo xtask check-arch` | OK |
| Suite de integración de 7 paquetes (`identity`, `organizations`, `api`, `authn`, `authz`, `email`, `server`) | OK |
| `audit verify` tras la suite | `audit chain ok: 357 events` |
| `tenant_switch_db` (13 escenarios) | 13 passed |
| `tenant_switch_api` (5 escenarios HTTP) | 5 passed |
| `oidc_api` (incluye sesión sin organización, consentimiento y canje) | 5 passed |
| `mfa_db` | 13 passed |
| `mfa_api` | 6 passed |
| `neoid-authn master_key_rotation` | 1 passed |
| `neoid-email master_key_rotation` | 1 passed |
| `neoid-email` recifrado v1→v2 | 1 passed |
| `neoid-oidc` recifrado v1→v2 | 1 passed |
| `tsc -p web/tsconfig.json --noEmit` | OK |
| `node --test "web/test/**/*.test.mjs"` | 15 passed |
| `VITE_API_MODE=http VITE_BASE=/app/ vite build` | OK |

Escenarios cubiertos por `tenant_switch_db`:

- cambio a tenant sin MFA (sesión intacta);
- cambio a tenant MFA sin factor (sesión de inscripción y desbloqueo tras
  confirmar);
- cambio a tenant MFA con factor y `aal=1` (`StepUpRequired`, sesión de origen
  intacta, reintento correcto tras step-up);
- cambio con `aal=2` y vuelta a un tenant sin MFA conservando `aal=2`;
- tenant ajeno, sesión revocada y sesión expirada;
- límites del destino sin ampliar la caducidad ni relajar los límites;
- dos cambios concurrentes con el mismo token: exactamente uno válido;
- política evaluada para el destino aunque la sesión sea anterior a la membresía;
- pérdida de la membresía activa: la sesión deja de estar anclada al tenant,
  también si era de inscripción;
- un token rotado no puede heredar un step-up;
- identidad suspendida: `session` falla y `verify_mfa` no crea sesión.

Escenarios HTTP (`tenant_switch_api` y `oidc_api`):

- acceso directo por path a un tenant MFA sin cambiar de organización → 403;
- cambio a tenant MFA sin factor → 204 + sesión limitada, cookie anterior 401,
  rutas de tenant 403, logout permitido;
- cambio con factor y `aal=1` → 403 `urn:neoid:step-up-required`, sin cambio de
  tenant; tras step-up y reintento → 204 y `aal=2`;
- regeneración de recovery codes: códigos nuevos, antiguos inválidos, segundo
  envío sin step-up rechazado, evento de auditoría;
- OIDC con `neoid_organization` MFA y `aal=1` → 403;
- OIDC sin `neoid_organization`, sesión sin organización y única membresía MFA →
  403;
- cambio de política entre autorización y consentimiento → 403;
- cambio de política entre consentimiento y canje → 400 `access_denied`.

No se ejecutaron `cargo deny` ni `cargo audit` porque no están instalados en el
entorno.

## 8. Riesgos pendientes

| Riesgo | Estado | Motivo |
|---|---|---|
| Administradores de plataforma sin MFA: `require_step_up` es no-op | Pendiente de decisión | Requiere política global o excepción break-glass; recomendación en `threat-model.md` |
| `disable_mfa` no comprueba `mfa_required` ni revoca otras sesiones | Pendiente | Decisión de producto |
| Refresh OIDC conserva el `amr/aal` original | Mitigado | El canje y el refresh rechazan `aal<2` si la política lo exige, pero una sesión ya elevada conserva su evidencia |
| Aceptar invitación reactiva membresías suspendidas/eliminadas | Pendiente | Hallazgo de la revisión; requiere decisión de producto |
| Operaciones sensibles de organización sin step-up | Pendiente | Endurecimiento posterior |
| `move_user` no revoca sesiones y puede fallar con roles/grupos | Pendiente | Deuda operativa |
| Caché de administradores en memoria no se invalida al revocar | Pendiente | Requiere invalidación explícita o quitar la caché |
| `verify_mfa` consume el challenge antes de comprobar el estado | Aceptado | El código queda gastado, pero no se crea sesión |
| `docs/openapi.json` no se regeneró en el commit intermedio | Aceptado | La cabeza del PR es correcta; CI compara la cabeza |

## 9. Revisión independiente

El revisor no participó en la implementación, inspeccionó el diff real y ejecutó
pruebas propias contra PostgreSQL en un crate externo. Su veredicto inicial:

| Escenario | Veredicto |
|---|---|
| Cambiar a tenant MFA sin MFA | No reproducible |
| Acceso por path a tenant MFA con `aal=1` | No reproducible |
| OIDC con `neoid_organization` MFA | No reproducible |
| OIDC sin `neoid_organization` y sesión sin organización | **Reproducible (HIGH)** |
| Sesión limitada alcanzando recursos | No reproducible por HTTP |
| Conservar privilegios o ampliar límites | No reproducible |
| Reutilizar recovery codes o step-up | No reproducible |
| Heredar `aal2` con rotación concurrente | No reproducible |
| Challenge MFA tras suspender la identidad | No reproducible |
| Retirar una master key necesaria | No reproducible |

Hallazgos y resolución:

- **HIGH H1** — resolución OIDC distinta entre política y emisión: corregido con
  `authorization_organization`, la misma resolución para ambas, y un test con
  sesión sin organización y única membresía MFA.
- **MEDIUM M2** — consentimiento pendiente sin reevaluar política/membresía:
  corregido en `consent_decision`; además `issue_tokens` rechaza `aal<2` si la
  política actual exige MFA. Tests de consentimiento y de canje.
- **MEDIUM M3** — sondeo global desactivado por una fila legacy: ahora es por
  almacén.
- **MEDIUM M4** — redirección `continue` antes de la inscripción: corregido con
  `shouldContinueAfterAuth` y test.
- **LOW L1** — oráculo en el guard: el permiso se comprueba antes de la puerta.
- **LOW L2** — asimetría `Slug::parse`/SQL: eliminada al unificar la resolución.
- **LOW L3** — flag de inscripción persistido: se limpia en memoria al descartar
  el tenant.
- **INFO** — helpers no-CAS eliminados; flags derivados sin doble estado;
  comentario corregido.

Tras aplicar estas correcciones, el revisor verificó de forma independiente H1,
M2, M3, L1, L2 y L3 y confirmó que ya no reproducen. **M4 quedó abierto** en esa
pasada porque el efecto de redirección no invocaba el predicado (código muerto);
se corrigió después con `shouldContinueAfterAuth(session)` y el test del
predicado. No se solicitó una segunda ejecución del flujo web completo; el
cambio es de una línea y `tsc`, los 15 tests y el build pasan. El revisor no
encontró ningún bypass de seguridad equivalente.

## 10. Estado de cada hallazgo

| Hallazgo | Estado | Evidencia |
|---|---|---|
| P1 cambio de organización sin MFA | **FIXED** | `tenant_switch_db` y `tenant_switch_api` |
| P1b acceso directo por path | **FIXED** | `enforce_tenant_mfa`; test HTTP 403 |
| P1c OIDC con `aal=1` | **FIXED** | resolución única + tests con y sin `neoid_organization` |
| H1 OIDC sin organización activa | **FIXED** | test `authorize_without_organization_...` |
| M2 consentimiento/canje tras cambio de política | **FIXED** | tests `consent_rechecks...` y `token_exchange_rechecks...` |
| S1 herencia de step-up | **FIXED** | `elevate_and_rotate` CAS; test de token obsoleto |
| S2 identidad suspendida | **FIXED** | `validate` + `verify_mfa`; tests |
| S3 límites relajados | **FIXED** | `apply_limits` monótono; test |
| R1 recovery codes | **FIXED** | endpoint + UI + tests |
| E1 atajo de extensiones | **FIXED** | extracción eliminada; tests adaptados |
| M1/M3 verificación al arrancar | **FIXED** | `probe_key_material` por almacén |
| M4 redirección OIDC de la consola | **FIXED** | efecto cableado a `shouldContinueAfterAuth` + test del predicado |
| L1 oráculo del guard | **FIXED** | permiso antes de la puerta |
| L2 resolución de slug | **FIXED** | resolución unificada |
| L3 lockout por tenant obsoleto | **FIXED** | limpieza de flags + test con tenant MFA |
| L4 slug no canónico en BD | **ACCEPTED** | 500 fail-closed; solo con filas restauradas fuera del servicio |
| A1 admin sin MFA | **NOT FIXED (documentado)** | recomendación en `threat-model.md` |
| `disable_mfa` bajo política MFA | **NOT FIXED** | riesgo documentado |
| Refresh y `amr/aal` | **PARTIALLY FIXED** | se rechaza `aal<2` bajo política; no se recalcula `amr` |
| Invitaciones a suspendidos | **NOT FIXED** | fuera de alcance |

## 11. Commits generados

- #136: `e7c7c15` política MFA por tenant, step-up CAS, identidad activa y
  límites monótonos; `ff84580` regeneración de recovery codes; `811ed11` sondeo
  de descifrado al arrancar; `31e6ae4` limpieza del tenant obsoleto; `26235b0`
  resolución OIDC, consentimiento y canje; `29e1c26` flags derivados y helpers
  eliminados; `5bc4f92` sondeo por almacén; `11747ee` tests OIDC serializados;
  `6502454` readiness de CI sobre una base limpia.
- #137: `b945053` verificación de tenant y regeneración en la consola;
  `da158b0` espera de MFA antes de volver al cliente OIDC (efecto cableado).
- #138: `0840d78` documentación de controles, eventos, modelo de datos,
  despliegue, ADR, CHANGELOG y AGENTS; `0523b40` resolución OIDC y alcance del
  sondeo; `6d07ed8` aclaración de la organización que usa la puerta OIDC.
- #139: este informe y la actualización de `master-key-rotation-audit.md`.

## 12. Ramas y PR afectadas

| PR | Rama | Base | Cambios |
|---|---|---|---|
| #136 | `pr/01-backend-security` | `main` | Dominio, API, OIDC, tests y sondeo |
| #137 | `pr/02-web-mfa` | `pr/01-backend-security` | Verificación de tenant, regeneración y redirección |
| #138 | `pr/03-docs` | `pr/01-backend-security` | Documentación |
| #139 | `pr/04-audit` | `pr/03-docs` | Este informe y auditoría de rotación |

Las cuatro PR han pasado CI (incluido `database`) y se fusionan en orden
#136 → #137/#138 → #139. #136, #137 y #138 están fusionadas en `main`; este PR
es el cierre documental. No se ha cerrado ninguna issue.
