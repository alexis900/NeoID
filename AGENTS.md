# NeoID — Guía del repositorio

NeoID es el sistema de identidad y acceso del ecosistema Neo: identidades globales, organizaciones, autenticación, autorización y federación OpenID Connect / OAuth 2.0.

Lee este documento antes de proponer o implementar cambios. La documentación de arquitectura es el contrato; el código deberá cumplirla o actualizarla mediante un ADR.

## Estado actual

**M5 completado (0.4.0).** Existen identidades globales, organizaciones, membresías, `TenantScope` auditado, autenticación Argon2id, sesiones con revocación y rotación, recuperación por email, throttle, MFA TOTP con recovery codes, step-up, catálogo de permisos, roles, grupos y middleware de autorización, con consola de login, MFA, grupos y roles.

## Reglas permanentes

1. **Issue primero.** No se implementa nada sin una issue con objetivo y criterios de aceptación verificables. GitHub Issues es la fuente de verdad de planificación.
2. **Rama por tarea.** Cada feature, fix, refactor, auditoría o cambio de arquitectura usa su propia rama (`feat/`, `fix/`, `refactor/`, `docs/`, `audit/`). No se trabaja directamente sobre `main`.
   - **Rama de fase opcional.** Si un hito necesita integrar varios PRs antes de estar publicable, se puede abrir una rama de desarrollo por fase (`dev/mN`, por ejemplo `dev/m1`). Nace de `main`, solo recibe PRs ya verificados, mantiene `main` siempre desplegable y se integra de vuelta con un PR de cierre al alcanzar la puerta de salida del hito.
   - Las ramas de fase son efímeras: se eliminan tras el PR de cierre y no sustituyen a las ramas por tarea. Si el hito cabe en PRs independientes contra `main`, no se crea.
3. **Criterios de aceptación = Definition of Done.** Una issue no se cierra con criterios sin cumplir. Si algo queda pendiente, se deja abierta y se reporta.
4. **Aislamiento multi-organización.** Toda operación de tenant exige `TenantScope` derivado de la sesión. El `organization_id` nunca se acepta desde el cuerpo de la petición. Toda consulta nueva necesita un test cross-tenant que demuestre denegación.
5. **Autorización en backend.** La UI puede ocultar, pero nunca decide. Cada endpoint declara el permiso que exige y tiene test de matriz rol × permiso.
6. **Sin criptografía ni protocolos propietarios.** Argon2id, JOSE y los flujos estándar se implementan con librerías mantenidas. No se escriben primitivas criptográficas.
7. **Fronteras de módulos.** Se respeta la dirección de dependencias de [modules.md](docs/architecture/modules.md). Un módulo no escribe tablas de otro. La violación rompe CI.
8. **NeoUI no se duplica.** NeoID no declara primitivas propias de interfaz (`Button`, `Table`, `Dialog`, `Toast`, formularios). Los compuestos de negocio componen `@neoui/react`. Si un patrón se repite, se propone a NeoUI.
9. **Exclusiones de alcance.** No se introduce LDAP, Kerberos, Active Directory, KDC, Group Policy, Netlogon ni servicios de directorio externos. Ver [scope.md](docs/scope.md).
10. **Migraciones forward-only.** Numeradas, inmutables una vez publicadas. Los cambios destructivos usan expand/contract en releases distintas.
11. **Versionado semántico.** `0.0.x` interno, `0.x.0` funcional, `1.0.0` estable. Ver [ADR-0005](docs/adr/0005-versioning-and-release.md).
12. **Documentación viva.** Todo cambio de API pública, modelo de datos, seguridad o despliegue actualiza su documento o añade un ADR. El CHANGELOG se actualiza en el mismo PR.
13. **Secretos fuera del repositorio.** Nunca se commitean claves, tokens, contraseñas ni ficheros `.env` reales. Los logs no contienen secretos ni PII innecesaria.
14. **Idioma.** Documentación y textos de producto en español. Identificadores, nombres de tablas, columnas, permisos y código en inglés. La UI recibe todas las cadenas desde la aplicación, nunca desde NeoUI.

## Mapa del repositorio

```text
crates/            Monolito modular (ver docs/architecture/modules.md)
migrations/        SQL forward-only
web/               Consola React + TypeScript
deploy/            Docker, Compose, systemd, instalación Linux
xtask/             Automatización del repositorio (check-arch)
docs/              Arquitectura, seguridad, operación, ADRs
```

## Comandos

La toolchain está fijada en `rust-toolchain.toml` (Rust 1.90). Desde la raíz:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo xtask check-arch
cargo deny check
```

`cargo xtask check-arch` compara `docs/architecture/modules.toml` con `cargo metadata`: falla ante una arista no declarada, un crate ausente o un ciclo.

Con PostgreSQL en marcha y un `neoid.toml` válido:

```bash
cargo run -p neoid-server -- migrate
cargo run -p neoid-server -- cleanup
cargo run -p neoid-server -- serve
```

Despliegue local con imagen y proxy:

```bash
./scripts/dev-secrets.sh
docker compose up -d --build
docker compose ps
```

La guía completa está en [docs/development.md](docs/development.md) y [docs/deployment.md](docs/deployment.md).

Consola web (NeoUI fijado por submódulo al tag `0.1.0`):

```bash
pnpm --dir web install --frozen-lockfile
pnpm --dir web build
pnpm --dir web test
```

La consola usa la API real con cookies; el adaptador en memoria solo sirve para pruebas visuales y no decide autorización. No se documentan comandos que no funcionen.

## Commits

Formato [Conventional Commits](https://www.conventionalcommits.org/es/v1.0.0/):

```text
<tipo>(<ámbito>): <descripción>
```

- **Tipos:** `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, `ci`, `chore`, `security`, `revert`.
- **Ámbitos:** `core`, `identity`, `orgs`, `groups`, `authn`, `authz`, `apps`, `oidc`, `audit`, `api`, `server`, `web`, `neoui`, `deploy`, `docs`.
- Descripción en imperativo, minúscula y sin punto final; máximo 72 caracteres.
- Cuerpo opcional: explica **qué** y **por qué**, no el cómo línea a línea.
- Footer: `Refs #123`; `Closes #123` solo si se cumplen todos los criterios de aceptación; `BREAKING CHANGE:` cuando rompa compatibilidad.
- Un commit, un cambio coherente. No se mezclan refactors con features ni formato con lógica.

Ejemplos:

```text
feat(authn): add session revocation endpoint
fix(oidc): reject reused authorization codes
docs(adr): record multi-tenancy decision
refactor(core): extract tenant scope newtype
security(authn): equalize login timing for unknown users
```

La validación automática del mensaje se añadirá en M1 junto con la CI.

## Antes de abrir un PR

- [ ] La issue existe y está enlazada.
- [ ] Tests añadidos o actualizados, incluido el caso cross-tenant si toca datos de organización.
- [ ] Migración acompañada de test desde base vacía.
- [ ] Auditoría emitida para acciones sensibles.
- [ ] OpenAPI actualizado si cambia la API.
- [ ] Documentación o ADR actualizado.
- [ ] Sin secretos, tokens ni PII en código o logs.
- [ ] CHANGELOG actualizado.
- [ ] CI verde y criterios de aceptación marcados.

## Seguridad

El contrato de parámetros está en [controls.md](docs/security/controls.md) y el perfil de protocolo en [oidc-profile.md](docs/security/oidc-profile.md). Ante una duda de seguridad, se abre una issue `kind/security` antes de implementar.
