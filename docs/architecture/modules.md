# Módulos

El backend es un monolito modular: un binario, varios crates, límites verificados en CI.

## Dirección de dependencias

```text
core            Tipos base, errores, config, secretos, AuditSink
│
├── identity         Identidad global, emails, credenciales, factores
├── organizations    Organizaciones, membresías, invitaciones
│   └── groups       Grupos y composición
├── authn            Login, sesiones, recuperación, throttle, MFA
├── authz            Permisos, roles, evaluación
├── applications     Aplicaciones, clientes OAuth, redirect URIs
│   └── oidc         Endpoints y estado del protocolo
├── audit            Registro append-only y consulta
└── api              Routers, DTOs, middleware, OpenAPI
    └── server       Binario, jobs, observabilidad
```

Una flecha significa «puede depender de». Las dependencias no declaradas están prohibidas.

## Responsabilidades

### `core`

- Identificadores tipados, tiempo, paginación, errores de dominio.
- Configuración validada y secretos.
- `MasterKeyRing`: resolución de la generación activa y la anterior de la master key.
- Trait `AuditSink` y tipos de evento.
- Utilidades de hash, tokens opacos y comparación constante.
- **No depende de** `axum`, `sqlx` ni de ningún dominio.

### `identity`

- Identidad global, emails y verificación.
- Credenciales de contraseña y factores MFA como datos.
- **Posee:** `identities`, `identity_emails`, `password_credentials`, `totp_factors`, `recovery_codes`, `webauthn_credentials`, `email_tokens`.
- **No decide** sesiones ni autorización.

### `organizations`

- Organizaciones, políticas, membresías e invitaciones.
- **Posee:** `organizations`, `memberships`, `organization_invitations`.
- **No posee** roles ni grupos; solo los referencia.

### `groups`

- Grupos y composición.
- **Posee:** `groups`, `group_members`.
- La composición usa `membership_id`, no `identity_id`, para garantizar coherencia de organización.

### `authn`

- Login, verificación de contraseña, sesiones, revocación, recuperación.
- Throttle y anti-enumeración.
- TOTP, recovery codes, passkeys WebAuthn y step-up.
- **Posee:** `sessions`, `auth_throttles`, `webauthn_challenges`.
- Emite `amr`/`aal`; no emite tokens OAuth.

### `authz`

- Catálogo de permisos, roles de sistema y personalizados.
- Asignación directa y por grupo; evaluación de permisos efectivos.
- Filtrado de permisos por aplicación y scopes para la emisión de tokens.
- Invariantes: no amplificación, último owner, coherencia de ámbito.
- **Posee:** `roles`, `permissions`, `role_permissions`, `membership_roles`, `group_roles`, `platform_role_assignments`.

### `applications`

- Aplicaciones, clientes OAuth, secretos, redirect URIs y scopes permitidos.
- Catálogo de permisos declarado por aplicación (`application_permissions`).
- Políticas de acceso por miembro, grupo o rol.
- **Posee:** `applications`, `application_permissions`, `oauth_clients`, `client_redirect_uris`, `client_allowed_scopes`, `scopes`, `application_group_access`, `application_role_access`.

### `oidc`

- Authorization, token, userinfo, revoke, logout, discovery y JWKS.
- Estado del protocolo: authorization requests, códigos, familias de refresh, revocaciones y claves.
- **Posee:** `authorization_requests`, `authorization_codes`, `refresh_token_families`, `refresh_tokens`, `access_token_revocations`, `signing_keys`, `consents`.
- **No implementa** primitivas criptográficas: usa `jsonwebtoken`, `rsa` y `aes-gcm`.
- **No decide** identidad ni permisos: consulta `identity`, `authn`, `authz` y `applications`.

### `audit`

- Registro append-only, cadena de integridad, consulta y exportación.
- **Posee:** `audit_events`.
- Implementa `AuditSink`; el resto de módulos no inserta directamente.

### `organizations`

- Organizaciones, membresías e invitaciones.
- `TenantScope`: organización activa, construible solo tras resolver una membresía activa.
- Auditoría de denegaciones de ámbito.

### `api`

- Routers Axum, DTOs, validación de entrada, middleware.
- Resolución de `TenantScope`, CSRF, rate limit, cabeceras.
- OpenAPI generado.
- No contiene reglas de negocio.

### `server`

- Composición de dependencias, configuración, jobs, métricas, apagado ordenado.
- Único punto de entrada del binario.

## Reglas de frontera

1. **Escrituras:** solo el módulo dueño escribe sus tablas.
2. **Lecturas cruzadas:** se usan las funciones de consulta del módulo dueño; los joins viven dentro del módulo que posee el agregado.
3. **Sin SQL en `api`:** la API llama a servicios de dominio.
4. **Sin `axum` en dominio:** los tipos de dominio no derivan de extractores.
5. **Auditoría:** se emite mediante `AuditSink`.
6. **Errores:** cada módulo define errores de dominio; `api` los traduce a `problem+json` sin filtrar detalles.
7. **Dependencias nuevas:** requieren actualizar `docs/architecture/modules.toml` y justificación en el PR.

## Verificación

`xtask check-arch` compara el grafo real de `cargo metadata` con la allowlist declarada en `docs/architecture/modules.toml`. CI falla ante una arista no permitida o un ciclo. Se implementa en M1.

## Tests por módulo

| Módulo | Tests mínimos |
|---|---|
| `core` | Configuración, tokens opacos |
| `identity` | Normalización de email, unicidad, verificación |
| `organizations` | Invitaciones, membresías, `TenantScope`, aislamiento |
| `groups` | Coherencia de organización en composición |
| `authn` | Contraseña, sesión, throttle, TOTP, replay |
| `authz` | Matriz rol × permiso, no amplificación, último owner |
| `applications` | Redirect URI exacta, secretos, scopes, namespace de permisos |
| `oidc` | PKCE, nonce, código de un uso, rotación, revocación |
| `audit` | Append-only, cadena de integridad |
