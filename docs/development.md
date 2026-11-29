# Desarrollo local

Guía reproducible para trabajar en NeoID sin desplegar nada.

## Requisitos

| Herramienta | Versión | Nota |
|---|---|---|
| Rust | 1.90 | La fija `rust-toolchain.toml`; `rustup` la instala sola |
| PostgreSQL | 17 | Contenedor o instancia local |
| Docker + Compose | 24+ | Opcional, para el despliegue completo |
| Git | reciente | — |

La consola web vive en `web/` y usa Node 24 con pnpm 11; NeoUI se consume como submódulo fijado al tag `0.1.7`.

## Primer arranque

```bash
git clone https://github.com/alexis900/NeoID.git
cd NeoID
rustc --version        # 1.90.0
cargo build --workspace
```

`cargo` descarga la toolchain y las dependencias fijadas en `Cargo.lock`.

## Consola web

```bash
git submodule update --init --recursive
pnpm --dir web install --frozen-lockfile
pnpm --dir web dev       # servidor de desarrollo
pnpm --dir web build     # build estático
pnpm --dir web test      # tests y axe
```

El despliegue con el `Caddyfile` del repositorio sirve la consola en `/app/`, así que el build debe generar rutas bajo ese prefijo y usar el cliente HTTP real:

```bash
VITE_API_MODE=http VITE_BASE=/app/ pnpm --dir web build
```

Sin `VITE_BASE` los assets se referencian desde `/` y la consola queda en blanco al abrir `/app/`; sin `VITE_API_MODE=http` se usa el cliente en memoria y la consola no llama a la API.

Hasta M3 la consola usa `web/src/api/mock.ts`; la autorización siempre se decide en el backend.

## Base de datos

Con Docker:

```bash
docker run -d --name neoid-dev-db \
  -e POSTGRES_USER=neoid \
  -e POSTGRES_PASSWORD=neoid \
  -e POSTGRES_DB=neoid \
  -p 5432:5432 \
  postgres:17-alpine
```

Sin Docker, crea un rol y una base con los mismos nombres en tu PostgreSQL local.

Las migraciones viven en `migrations/` y son forward-only. Se aplican con un subcomando explícito; el servidor nunca migra solo:

```bash
cp neoid.toml.example neoid.toml
cargo run -p neoid-server -- migrate
```

`migrate` es idempotente y usa un advisory lock de PostgreSQL, así que puede ejecutarse en paralelo sin daño.

## Configuración

`neoid.toml` no se versiona. Copia el ejemplo y ajusta lo mínimo:

```toml
environment = "development"
issuer = "http://localhost:8080"
listen = "127.0.0.1:8080"

[database]
url = "postgres://neoid:neoid@localhost:5432/neoid"
```

Cualquier valor puede venir del entorno:

```bash
export NEOID_DATABASE_URL="postgres://neoid:neoid@localhost:5432/neoid"
export NEOID_METRICS_ENABLED=true
```

Cada variable admite un compañero `_FILE` que apunta a un fichero, útil para secretos:

```bash
export NEOID_DATABASE_URL_FILE=/run/secrets/database_url
```

La configuración se valida al arrancar. En `production` falla si el issuer no es HTTPS, si las cookies no son seguras o si `master_key`/`master_key_previous` tienen menos de 32 bytes. La generación activa se declara con `NEOID_MASTER_KEY_VERSION`; la anterior solo se configura durante una rotación. Los secretos nunca aparecen en logs ni en `Debug`.

## Ejecutar

```bash
cargo run -p neoid-server -- serve
```

| Endpoint | Uso |
|---|---|
| `GET /healthz` | Viveza, sin tocar la base de datos |
| `GET /readyz` | Conexión y migraciones |
| `GET /metrics` | Prometheus; solo si `metrics.enabled = true` |
| `GET /openapi.json` | Contrato OpenAPI; CI lo regenera y falla si hay drift |

```bash
curl http://localhost:8080/healthz
curl http://localhost:8080/readyz
```

Los logs son JSON. Ajusta el nivel con `RUST_LOG=debug`.

## Tests y verificación

Antes de abrir un PR:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo xtask check-arch
cargo deny check
```

Los tests no necesitan PostgreSQL: el router usa un pool perezoso y la configuración se prueba con TOML en memoria.

## Integración continua

Cada push a `main` o `dev/**` y cada PR ejecutan:

| Job | Qué comprueba | Tiempo orientativo |
|---|---|---|
| `architecture` | `cargo xtask check-arch` | 15–25 s |
| `backend` | `fmt`, `clippy -D warnings`, tests | 30–45 s |
| `database` | Migración desde base vacía, idempotencia y `/readyz` sobre PostgreSQL 17 | ~1 min 45 s |
| `dependencies` | `cargo deny check` (advisories, licencias, bans) | 20–25 s |
| `commits` | Conventional Commits del PR | 5–7 s |
| `web` | Submódulo público, `pnpm build` y `pnpm test` | ~1 min |

En total, unos 2–4 minutos en frío y menos con la caché de Rust. El build de la imagen se valida en local con `docker compose build`; no se ejecuta en cada PR para no duplicar la compilación en release.

### Entorno sin enlazador C

Si el host no tiene `cc` (por ejemplo, un contenedor mínimo sin `build-essential`), ejecuta lo mismo dentro de Rust:

```bash
docker run --rm -v "$PWD:/work" -w /work \
  -v neoid-cargo:/usr/local/cargo/registry \
  rust:1.90-slim \
  bash -c "cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace"
```

Con Podman, cambia `docker` por `podman` y añade `:z` al volumen del repositorio en sistemas con SELinux.

## Estructura y límites

- `crates/`: monolito modular. Cada crate es un módulo con su propio dominio.
- `docs/architecture/modules.toml`: allowlist de dependencias internas.
- `cargo xtask check-arch` falla si una arista no está declarada, si falta un crate o si hay un ciclo.
- `migrations/`: SQL forward-only, numerado e inmutable una vez publicado.
- `xtask/`: automatización del repositorio.

Añadir una dependencia entre módulos exige actualizar `modules.toml` y justificarlo en el PR.

## Convenciones de trabajo

1. Cada cambio nace de una issue con criterios verificables.
2. Rama por tarea (`feat/`, `fix/`, `refactor/`, `docs/`, `audit/`); los hitos pueden usar una rama de fase `dev/mN`.
3. Commits en [Conventional Commits](https://www.conventionalcommits.org/es/v1.0.0/), validados en CI.
4. Documentación y textos en español; identificadores, tablas, permisos y código en inglés.
5. Sin secretos, tokens ni PII en el repositorio, los tests o los logs.

Detalle completo en [AGENTS.md](../AGENTS.md).

## Problemas frecuentes

| Síntoma | Causa y solución |
|---|---|
| `linker cc not found` | Falta un compilador C; usa el contenedor de arriba |
| `cannot connect to PostgreSQL` | Contenedor parado, puerto ocupado o URL incorrecta |
| `readyz` responde 500 | Base inaccesible o migración fallida; revisa el log |
| `invalid configuration ... must be at least 32 bytes` | `master_key` o `master_key_previous` corta en producción |
| `previous master key is not configured` | Quedan filas de la generación anterior y falta `NEOID_MASTER_KEY_PREVIOUS` |
| `cargo xtask check-arch` falla | Arista no declarada en `modules.toml` o ciclo real |
| `cargo deny check` falla por licencia | Añade la licencia a `deny.toml` solo tras revisarla |

## Siguientes pasos

- [Despliegue](deployment.md): imagen, Compose, TLS y secretos.
- [Arquitectura](architecture/overview.md): runtime y límites de confianza.
- [Roadmap](roadmap.md): qué llega en cada hito.
