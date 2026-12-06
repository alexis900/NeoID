# NeoID — Guía del repositorio

NeoID es el sistema de identidad y acceso del ecosistema Neo: identidades globales, organizaciones, autenticación, autorización y federación OpenID Connect / OAuth 2.0.

Lee este documento antes de proponer o implementar cambios. La arquitectura documentada es el contrato; si el código la cambia, actualiza el documento o añade un ADR. Guías operativas: [development](docs/development.md) y [deployment](docs/deployment.md).

## Estado actual

**M6 completado (0.5.0).** Existen identidades globales, organizaciones, membresías, `TenantScope` auditado, autenticación Argon2id, sesiones con revocación y rotación, recuperación por email, throttle, MFA TOTP con recovery codes, step-up, catálogo de permisos, roles, grupos, middleware de autorización y un proveedor OpenID Connect/OAuth 2.0 con aplicaciones, clientes, consentimiento, PKCE, refresh rotation, UserInfo, revocación, logout, discovery y JWKS, con consola de login, consentimiento, aplicaciones, grupos y roles. Las passkeys WebAuthn se añaden como segundo factor (ADR-0019); el login passwordless queda para una fase posterior. M7 (auditoría y endurecimiento) es el siguiente hito.

## Reglas permanentes

1. **Issue primero.** No se implementa nada sin una issue con objetivo y criterios de aceptación verificables. GitHub Issues es la fuente de verdad de planificación.
2. **Rama por tarea.** Cada feature, fix, refactor, auditoría o cambio de arquitectura usa su propia rama (`feat/`, `fix/`, `refactor/`, `docs/`, `audit/`). No se trabaja directamente sobre `main`.
   - **Rama de fase opcional.** Si un hito necesita integrar varios PRs antes de estar publicable, se puede abrir una rama de desarrollo por fase (`dev/mN`). Nace de `main`, solo recibe PRs ya verificados, mantiene `main` desplegable y se integra con un PR de cierre.
   - Las ramas de fase son efímeras: se eliminan tras el PR de cierre y no sustituyen a las ramas por tarea.
3. **Criterios de aceptación = Definition of Done.** Una issue no se cierra con criterios sin cumplir. Si algo queda pendiente, se deja abierta y se reporta.
4. **Aislamiento multi-organización.** Toda operación de tenant exige `TenantScope` derivado de la sesión. El `organization_id` nunca se acepta desde el cuerpo. Toda consulta nueva necesita un test cross-tenant que demuestre denegación.
5. **Autorización en backend.** La UI puede ocultar, pero nunca decide. Cada endpoint declara el permiso que exige y tiene test de matriz rol × permiso.
6. **Sin criptografía ni protocolos propietarios.** Argon2id, JOSE y los flujos estándar se implementan con librerías mantenidas. No se escriben primitivas criptográficas.
7. **Fronteras de módulos.** Se respeta la dirección de dependencias de [modules.md](docs/architecture/modules.md). Un módulo no escribe tablas de otro. La violación rompe CI.
8. **NeoUI no se duplica.** NeoID no declara primitivas propias de interfaz (`Button`, `Table`, `Dialog`, `Toast`, formularios). Los compuestos de negocio componen `@neoui/react`. Si un patrón se repite, se propone a NeoUI.
9. **Exclusiones de alcance.** No se introduce LDAP, Kerberos, Active Directory, KDC, Group Policy, Netlogon ni servicios de directorio externos. Ver [scope.md](docs/scope.md).
10. **Migraciones forward-only.** Numeradas, inmutables una vez publicadas. Los cambios destructivos usan expand/contract en releases distintas.
11. **Versionado semántico.** `0.0.x` interno, `0.x.0` funcional, `1.0.0` estable. Ver [ADR-0005](docs/adr/0005-versioning-and-release.md).
12. **Documentación viva.** Todo cambio de API pública, modelo de datos, seguridad o despliegue actualiza su documento o añade un ADR. El CHANGELOG se actualiza en el mismo PR, en `[Unreleased]` (Keep a Changelog).
13. **Secretos fuera del repositorio.** Nunca se commitean claves, tokens, contraseñas ni `.env` reales. Los logs no contienen secretos ni PII innecesaria.
14. **Idioma.** Documentación y textos de producto en español. Identificadores, tablas, columnas, permisos y código en inglés. La UI recibe las cadenas desde la aplicación, nunca desde NeoUI. En la consola, todo texto visible pasa por `t(...)`; los catálogos están en `web/src/locales/es.ts` y `web/src/locales/en.ts`, las claves son identificadores punteados en inglés (`account.avatar.upload`) y ninguna cadena de interfaz se hardcodea en los componentes.

## Mapa y límites

- `crates/`: monolito modular. `neoid-server` es el composition root; `neoid-api/src/routes.rs` cablea rutas y middleware; cada crate de dominio posee sus tablas y servicios.
- `docs/architecture/modules.toml` es la allowlist de dependencias internas. Una arista nueva exige actualizarla; `cargo xtask check-arch` falla si no.
- `migrations/`: SQL forward-only y numerado. `sqlx::migrate!` las embebe en el binario: tras añadir o editar una migración, recompila. El servidor no migra solo.
- `web/`: React 19 + TypeScript + Vite. `web/vendor/neoui` es un submódulo (actualmente 0.1.7); inicialízalo con `git submodule update --init --recursive`.
- `deploy/`: Docker, Compose, Caddy y secretos. No hay unidades systemd en el repositorio.
- `xtask/`: `cargo xtask check-arch` (alias en `.cargo/config.toml`).
- `docs/`: arquitectura, seguridad, operación y ADRs. `docs/openapi.json` se genera y se versiona.

## Verificación

Toolchain fijada en `rust-toolchain.toml` (Rust 1.90, edition 2024). Orden de CI, desde la raíz:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo xtask check-arch
cargo deny check
```

- `cargo test` omite los tests `#[ignore]`. La mayoría de integración necesita PostgreSQL 17 migrado y `TEST_DATABASE_URL`:

```bash
TEST_DATABASE_URL=postgres://neoid:neoid@localhost:5432/neoid \
  cargo test -p neoid-identity -p neoid-organizations -p neoid-api -p neoid-authn -p neoid-authz -p neoid-email -- --ignored
```

- Los tests de BD de `neoid-authz` también se ejecutan en el job `database`. Para ejecutarlos solos:

```bash
TEST_DATABASE_URL=... cargo test -p neoid-authz -- --ignored
```

- Si cambias rutas, DTOs u OpenAPI, regenera el contrato; CI falla por drift y no conviene editar `docs/openapi.json` a mano:

```bash
cargo run -q -p neoid-server -- openapi > docs/openapi.json
```

- `cargo deny check` y `cargo audit` se ejecutan en CI. Si no están instalados: `cargo install cargo-deny cargo-audit`. `cargo audit` ignora `RUSTSEC-2023-0071` y `RUSTSEC-2026-0459` (ver CI).
- Los lints del workspace prohíben `unsafe` y marcan `missing_docs`; `-D warnings` convierte los avisos en fallo.

## Base de datos y ejecución

- Configuración local: copia `neoid.toml.example` a `neoid.toml` (ignorado). No uses `deploy/neoid.toml` para desarrollo: es producción.
- Cada `NEOID_*` admite un `_FILE` para secretos (Docker secrets).
- Migración explícita e idempotente (advisory lock); el servidor no migra al arrancar:

```bash
cargo run -p neoid-server -- migrate
cargo run -p neoid-server -- cleanup
cargo run -p neoid-server -- audit verify
cargo run -p neoid-server -- keys rotate
cargo run -p neoid-server -- keys reencrypt
cargo run -p neoid-server -- keys verify
cargo run -p neoid-server -- admin reset-mfa <identity-id>
cargo run -p neoid-server -- serve
```

- Tras aplicar la migración `0023`, ejecuta `keys reencrypt` una vez con la master key actual para actualizar las filas del formato heredado al formato v2 (HKDF y AAD ligado a fila); `keys verify` comprueba que no queda ninguna fila en v1.

- `cleanup` purga `email_tokens` (7 días), sesiones caducadas o revocadas (7 días), challenges MFA (1 día), invitaciones (30 días), entradas de throttle (1 día), factores TOTP desactivados (30 días), claves de firma retiradas (30 días) y estado OIDC caducado (authorization requests, familias de refresh y revocaciones de acceso); no purga auditoría.
- `deploy/db/init/01-roles.sh` solo se ejecuta al inicializar un volumen vacío. Para bases existentes, los cambios de roles o privilegios van en una migración.
- En producción la configuración falla si el issuer no es HTTPS, `cookie_secure` es false o `master_key`/`master_key_previous` tienen menos de 32 bytes. La rotación de la master key usa `NEOID_MASTER_KEY_VERSION` y `NEOID_MASTER_KEY_PREVIOUS`; `keys reencrypt` migra firma, TOTP y correo y `keys verify` es la puerta para retirar la clave anterior.

## Consola web

- Node 24 y pnpm 11.25.0.

```bash
git submodule update --init --recursive
pnpm --dir web install --frozen-lockfile
pnpm --dir web test
```

- `pnpm --dir web test` usa `node --test` y axe, no vitest.
- **i18n:** las claves son identificadores punteados en inglés (`account.avatar.upload`) y los valores viven en `web/src/locales/es.ts` y `web/src/locales/en.ts`; `web/src/i18n.tsx` solo contiene el contexto y el provider. Al añadir texto visible, añade la entrada en ambos catálogos y úsalo con `t(...)`. Los mensajes de error que se muestran al usuario también se traducen con `t(cause.message)`. Los identificadores técnicos (`SMTP`, `Client ID`, nombres de scopes) pueden quedar sin traducir. `I18nProvider` actualiza `document.documentElement.lang`.
- Para el despliegue bajo Caddy en `/app/`, usa el cliente HTTP real y el prefijo correcto:

```bash
VITE_API_MODE=http VITE_BASE=/app/ pnpm --dir web build
```

- Sin `VITE_API_MODE=http` se bundlea `src/api/mock.ts`; sin `VITE_BASE=/app/` los assets apuntan a `/` y `/app/` queda en blanco. El job `web` de CI compila sin esos flags, así que un CI verde no valida el bundle de despliegue.
- `web/dist/` está ignorado y `compose.yaml` lo monta en Caddy: si no existe, `/app/` sirve vacío.
- El job `web` de CI clona el submódulo público y compila con el cliente mock; el build de despliegue usa `VITE_API_MODE=http` y `VITE_BASE=/app/`.

## Despliegue

```bash
VITE_API_MODE=http VITE_BASE=/app/ pnpm --dir web build
./scripts/dev-secrets.sh
docker compose up -d --build
docker compose ps
```

- `scripts/dev-secrets.sh` deja `deploy/secrets/` en 0700 y los ficheros en 0644 porque Compose los monta y el contenedor corre como UID 65532. No los cambies a 0400 sin ajustar el montaje.
- `deploy/secrets/` y `.env` están ignorados; nunca los commitees.
- `NEOID_ADMIN_IDENTITIES` solo siembra `platform_admins` en el primer bootstrap (marcador `platform_admin_bootstrap`). Después, `platform_admins` es la fuente de verdad: para revocar usa `PUT /v1/admin/users/{id}/admin` con `is_admin=false`, que surte efecto inmediato. Vaciar la tabla no re-siembra la variable; para un re-seed deliberado, elimina el marcador y reinicia.
- Caddy sirve `/app/*` desde `web/dist` y proxyfica `/v1/*` al servicio `neoid`; `/metrics` no se publica.

## Commits y PRs

- Remoto `github.com/alexis900/NeoID`; autenticación con `gh` por HTTPS.
- Formato [Conventional Commits](https://www.conventionalcommits.org/es/v1.0.0/). `scripts/check-commit-messages.sh` se ejecuta en cada PR: exige tipo, scope opcional y descripción en minúscula; el asunto no puede superar 100 caracteres (apunta a ~72).
- **Tipos:** `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, `ci`, `chore`, `security`, `revert`.
- **Ámbitos:** el crate o área tocada (`core`, `identity`, `orgs`, `groups`, `authn`, `authz`, `apps`, `oidc`, `audit`, `api`, `server`, `web`, `neoui`, `deploy`, `docs`, `email`, `settings`, `admin`).
- `Refs #123`; `Closes #123` solo si se cumplen todos los criterios. `BREAKING CHANGE:` cuando rompa compatibilidad.
- Un commit, un cambio coherente; no mezcles refactors con features ni formato con lógica.
- En tareas largas, ve creando commits pequeños y coherentes en la rama de trabajo a medida que avanzas; no abras PRs hasta que el usuario lo pida o la tarea esté lista para revisión.
- Checklist del PR en `.github/PULL_REQUEST_TEMPLATE.md`: issue, tests, cross-tenant, migración desde base vacía, auditoría, OpenAPI, docs/ADR, CHANGELOG, ausencia de secretos/PII y CI verde.
- Licencia Apache-2.0 (D13, [ADR-0012](docs/adr/0012-apache-2.0-license.md)); el código de este repositorio se distribuye bajo ese término. NeoUI también es Apache-2.0 desde 0.1.7.

## Seguridad

- Contrato: `docs/security/controls.md`; eventos: `docs/security/audit-events.md`; perfil OIDC: `docs/security/oidc-profile.md`; modelo de amenazas: `docs/security/threat-model.md`.
- `TenantScope` se deriva de la sesión y del path; el `organization_id` nunca viene del cuerpo. Toda consulta de tenant necesita un test cross-tenant.
- La política `mfa_required` se evalúa contra la organización de cada operación de tenant (`TenantScope`, guard y OIDC), no solo en el login; una ruta nueva que resuelva sesión debe pasar por la puerta de `crates/neoid-api/src/tenant.rs`.
- Todo `platform_admin` y todo rol de plataforma con permisos `platform.*` debe tener MFA. La puerta `enforce_admin_mfa` limita una sesión sin factor a inscripción/logout y una con factor y `aal=1` a step-up/logout; se aplica también a OIDC (authorize, canje, refresh y UserInfo), cambio de organización y guard de permisos. El break-glass es `neoid-server admin reset-mfa <identity-id> --reason ...`, auditado como `admin.user.mfa.reset` con `operator=cli`, host, entorno, motivo, `operation_id` y resultado.
- Las rutas de tenant se cablean en `crates/neoid-api/src/routes.rs` y se protegen con `guard(...)`; una ruta nueva sin guard es un fallo de autorización.
- Las operaciones sensibles exigen step-up de ≤5 min; no basta con `require_admin`.
- La auditoría es append-only por contrato (`AC-07`); no añadas código que actualice o borre `audit_events`.
- Para una vulnerabilidad explotable, usa [SECURITY.md](SECURITY.md); no abras una issue pública. Para dudas de diseño, abre una issue `kind/security`. No documentes comandos que no hayas verificado.
