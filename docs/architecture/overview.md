# Arquitectura

## Contexto

NeoID es el proveedor de identidad del ecosistema Neo. Las aplicaciones consumidoras delegan la autenticación en NeoID mediante OpenID Connect y reciben autorización mediante OAuth 2.0. La consola de administración y la consola de cuenta son aplicaciones React servidas por el mismo backend.

```text
Navegador ──► Caddy/Traefik (TLS) ──► NeoID (Axum)
                                        ├── API REST + consola
                                        ├── OIDC / OAuth 2.0
                                        └── PostgreSQL
```

## Principios

1. **Monolito modular.** Un binario, módulos con límites verificados. Sin microservicios.
2. **La organización es el eje.** Todo dato de tenant lleva `organization_id`; toda operación exige `TenantScope`.
3. **Deny by default.** Autorización explícita, clientes OAuth creados por administración, redirect URIs exactas.
4. **El backend decide.** La consola nunca es autoridad de permisos.
5. **Protocolos estándar.** OIDC Core, OAuth 2.0, PKCE, RFC 7009, RFC 9068. Sin extensiones propietarias.
6. **NeoUI no conoce el negocio.** La interfaz compartida no accede a API ni decide autenticación.
7. **Operación simple.** PostgreSQL es la única dependencia de estado. Sin Redis en 0.x.

## Módulos

El detalle de responsabilidades y dependencias está en [modules.md](modules.md). El resumen:

| Módulo | Responsabilidad |
|---|---|
| `core` | Tipos base, errores, configuración, secretos, `TenantScope`, auditoría como trait |
| `identity` | Identidad global, emails, credenciales, factores |
| `organizations` | Organizaciones, membresías, invitaciones |
| `groups` | Grupos y composición |
| `authn` | Login, sesiones, recuperación, throttle, MFA |
| `authz` | Permisos, roles y evaluación |
| `applications` | Aplicaciones, clientes OAuth, redirect URIs |
| `oidc` | Endpoints y estado del protocolo |
| `audit` | Registro append-only y consulta |
| `api` | Routers, DTOs, middleware, OpenAPI |
| `server` | Binario, jobs, observabilidad, apagado |

## Superficie HTTP

Todo se sirve desde el mismo origen para simplificar cookies, CSRF, CSP y SSO.

```text
/                                  Redirección a /admin o /account
/login, /mfa, /consent, /logout    SPA de autenticación
/account/*                         Autoservicio
/admin/*                           Consola de organización y plataforma
/api/v1/*                          API REST de gestión
/oauth2/authorize                  Authorization endpoint
/oauth2/token                      Token endpoint
/oauth2/userinfo                   UserInfo
/oauth2/revoke                     Revocación (RFC 7009)
/oauth2/logout                     RP-initiated logout
/.well-known/openid-configuration  Discovery
/.well-known/jwks.json             Claves públicas
/healthz, /readyz, /metrics        Operación
```

`/metrics` no se expone públicamente. TLS termina en el proxy; la aplicación solo confía en `X-Forwarded-*` de proxies declarados en configuración.

## Flujo de una petición

1. Proxy → cabeceras de seguridad y límite de cuerpo.
2. Request ID, tracing y métricas.
3. Parseo y validación de entrada (tamaño, tipo, forma).
4. Autenticación de la superficie: cookie de sesión o cliente OAuth.
5. Resolución de `TenantScope` desde la ruta y la sesión.
6. Autorización: permiso exigido por el handler.
7. Servicio de dominio dentro de una transacción.
8. Evento de auditoría (éxito o denegación).
9. Respuesta JSON o `problem+json`; sin filtrar detalles internos.

## Sesiones y tokens

| Artefacto | Formato | Vida |
|---|---|---|
| Sesión de consola | Opaco 256 bits, hash en BD | 30 min idle / 12 h absoluta |
| Sesión SSO del OP | Opaco 256 bits, hash en BD | Igual |
| Authorization code | Opaco 256 bits, un uso | 60 s |
| Access token | JWT RS256 `at+jwt` | 10 min |
| ID token | JWT RS256 | 10 min |
| Refresh token | Opaco 256 bits, rotatorio | 30 días |

Los detalles y la justificación están en [ADR-0004](../adr/0004-oidc-provider.md), [controls.md](../security/controls.md) y [oidc-profile.md](../security/oidc-profile.md).

## Jobs en proceso

Un ejecutor con outbox y advisory lock de PostgreSQL cubre limpieza de expirados, reintentos de email, verificación de la cadena de auditoría y comprobación de rotación de claves. No hay colas externas en 0.x.

## Despliegue

- Contenedor único para la aplicación; PostgreSQL como servicio aparte.
- Proxy con TLS (Caddy o Traefik) delante.
- Imagen multi-stage, non-root, rootfs read-only.
- Instalación nativa con binario musl y unidad systemd endurecida.
- Migraciones con subcomando explícito y bloqueo de aviso; no automáticas en producción por defecto.

## Stack

| Componente | Elección |
|---|---|
| Lenguaje backend | Rust estable, toolchain fijada |
| HTTP | Axum 0.8 |
| Persistencia | SQLx + PostgreSQL |
| Frontend | React 19 + TypeScript + Vite |
| UI | NeoUI (`@neoui/tokens`, `@neoui/react`) |
| Contrato | OpenAPI 3.1 generado desde el código |
| Observabilidad | `tracing`, métricas Prometheus, logs JSON |

Las versiones exactas se fijan en `Cargo.lock` y `pnpm-lock.yaml` al iniciar M1. `sqlx` 0.9.1 se validará antes de adoptarla; si hay fricción, se fija 0.8.x estable.

## No objetivos

- Extracción prematura de servicios.
- Consistencia multi-región.
- Directorio LDAP/AD.
- Motor de políticas arbitrario; las políticas son explícitas y auditables.
