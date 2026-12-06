# Modelo de datos

## Convenciones

- UUID v7 para entidades; `bigserial` para auditoría.
- `timestamptz` en UTC; `inet` para direcciones IP.
- Email normalizado por la aplicación en `email_normalized` con índice único. Sin `citext`.
- `jsonb` solo para metadatos acotados, nunca para reglas de negocio.
- Claves compuestas por organización en tablas hijas para impedir cruces.
- Sin borrados destructivos en auditoría. Identidades se desactivan y anonimizan.
- Migraciones forward-only con patrón expand/contract.

## Identidad global

La identidad no pertenece a ninguna organización. Es la cuenta única que se reutiliza en todas.

### `identities`

| Columna | Tipo | Notas |
|---|---|---|
| `id` | uuid PK | v7 |
| `status` | enum | `pending`, `active`, `suspended`, `deactivated` |
| `display_name` | text | |
| `locale` | text | |
| `created_at`, `updated_at` | timestamptz | |
| `deactivated_at` | timestamptz | |

### `identity_emails`

`id`, `identity_id`, `email`, `email_normalized` (unique), `verified_at`, `is_primary` (único parcial por identidad), `created_at`.

### `password_credentials`

`identity_id` PK, `password_hash` (PHC), `params_version`, `updated_at`, `compromised_at`.

### `totp_factors`

`id`, `identity_id`, `secret_ciphertext`, `secret_nonce`, `secret_key_version`, `secret_crypto_version`, `algorithm`, `digits`, `period`, `confirmed_at`, `last_used_step`, `disabled_at`.

### `recovery_codes`

`id`, `identity_id`, `code_hash`, `used_at`, `created_at`. Al regenerarlos se
borran todos los de la identidad y se insertan los nuevos en la misma
transacción; solo los hashes llegan a la base de datos.

### `mfa_challenges`

`id`, `identity_id`, `token_hash` (unique), `ip`, `user_agent`, `attempts`, `created_at`, `expires_at`, `consumed_at`.

### `webauthn_credentials`

`id`, `identity_id`, `credential_id` (unique), `passkey` (jsonb con el `Passkey` público de `webauthn-rs`), `name`, `created_at`, `last_used_at`.

- La etiqueta mide entre 1 y 100 caracteres.
- `credential_id` es único globalmente, no solo por identidad.
- Pertenece a `neoid-identity`; la ceremonia de `neoid-authn` la inserta y
  actualiza mediante los métodos del módulo dueño.

### `webauthn_challenges`

`id`, `identity_id`, `kind` (`registration`, `authentication`, `step_up`), `mfa_challenge_id`, `state` (jsonb), `ip`, `attempts`, `created_at`, `expires_at`, `consumed_at`.

- `authentication` exige `mfa_challenge_id`; `registration` y `step_up` lo prohíben.
- Vida de 5 minutos, consumo único y máximo de 5 intentos.
- El estado solo vive en servidor; nunca se acepta desde el cliente.

### `email_tokens`

`id`, `identity_id`, `purpose` (`verify_email`, `reset_password`), `token_hash`, `email`, `expires_at`, `used_at`, `created_at`.

## Organizaciones

### `organizations`

`id`, `slug` (unique), `name`, `status`, `mfa_required`, `session_idle_seconds`, `session_absolute_seconds`, `password_min_length`, `default_role_id` (FK a `roles`, misma organización), `allowed_email_domains` (text[]), `created_at`, `archived_at`.

### `memberships`

`id`, `organization_id`, `identity_id`, `status` (`invited`, `active`, `suspended`, `removed`), `joined_at`.

- `UNIQUE (organization_id, identity_id)`
- `UNIQUE (organization_id, id)` para FKs compuestas.

### `organization_invitations`

`id`, `organization_id`, `email`, `role_id`, `token_hash`, `expires_at`, `invited_by`, `accepted_at`, `revoked_at`.

## Grupos

### `groups`

`id`, `organization_id`, `slug`, `name`, `description`, `created_at`.

- `UNIQUE (organization_id, slug)`, `UNIQUE (organization_id, id)`.

### `group_members`

`group_id`, `membership_id`, `added_at`, `added_by`.

- FK compuesta a `memberships (organization_id, id)` para impedir miembros de otra organización.

## Autorización

### `roles`

`id`, `organization_id` (NULL = rol de plataforma), `key`, `name`, `description`, `is_system`, `created_at`.

- Unicidad parcial: `(organization_id, key)` cuando no es NULL; `(key)` cuando es NULL.

### `permissions`

`key` PK, `description`, `category`. Catálogo global sembrado por migración/código. No editable por organizaciones.

- Los permisos de aplicación usan la forma `<app>.<resource>.<action>` y `category` es el slug de la aplicación.
- Un permiso de aplicación exige una fila en `application_permissions` y no puede declararse desde otra aplicación.

### `role_permissions`

`role_id`, `permission_key`.

### `membership_roles`

`membership_id`, `role_id`, `granted_by`, `granted_at`.

- El rol y la membresía deben pertenecer a la misma organización.

### `group_roles`

`group_id`, `role_id`, `granted_by`, `granted_at`.

### `platform_role_assignments`

`identity_id`, `role_id` (rol global), `granted_by`, `granted_at`.

Los roles `owner`, `admin` y `member` se siembran por organización mediante trigger; la migración `0017` enlaza las membresías existentes. Los roles de plataforma viven con `organization_id = NULL`.

### Permisos iniciales

```text
platform.org.create        platform.org.archive
platform.admin.manage      platform.key.rotate
platform.audit.read

org.settings.read          org.settings.update
org.member.read            org.member.invite
org.member.update          org.member.remove
org.group.read             org.group.manage
org.role.read              org.role.manage
org.role.assign            org.app.read
org.app.manage             org.client.manage
org.session.read           org.session.revoke
org.audit.read             org.invitation.manage
```

## Aplicaciones y clientes

### `applications`

`id`, `organization_id`, `slug`, `name`, `description`, `status`, `access_policy` (`open`, `members`, `groups`, `roles`), `created_at`.

- `UNIQUE (slug)` global.
- El slug es inmutable porque forma parte de las claves de permiso y de los scopes.

### `application_permissions`

`application_id`, `permission_key`.

- Declara el catálogo de permisos que consume la aplicación.
- `permission_key` debe existir en `permissions` y empezar por `<application.slug>.`.
- `PRIMARY KEY (application_id, permission_key)`.

### `oauth_clients`

`id`, `application_id`, `client_id` (unique), `client_secret_hash` (NULL si público), `client_type`, `token_endpoint_auth_method`, `require_pkce`, `access_token_ttl`, `refresh_token_ttl`, `created_at`, `last_secret_rotated_at`, `disabled_at`.

### `client_redirect_uris`

`id`, `client_id`, `uri`, `kind` (`redirect`, `post_logout`), `created_at`. Coincidencia exacta.

### `client_allowed_scopes`

`client_id`, `scope_key`.

### `scopes`

`key` PK, `description`, `claims` (text[]). Catálogo estándar y `neoid.*`.

- Los scopes de aplicación reutilizan la clave del permiso (`<app>.*`).
- `neoid.permissions` solicita el claim `permissions` en el access token.

### `application_group_access` / `application_role_access`

`application_id`, `group_id` o `role_id`. Solo aplican según `access_policy`.

## Sesiones y protocolo

### `sessions`

`id`, `identity_id`, `kind` (`admin`, `sso`, `account`), `token_hash` (unique), `organization_id`, `amr` (text[]), `aal`, `step_up_at`, `mfa_enrollment_required`, `idle_seconds`, `absolute_seconds`, `ip`, `user_agent`, `created_at`, `last_seen_at`, `idle_expires_at`, `absolute_expires_at`, `revoked_at`, `revoke_reason`.

`mfa_enrollment_required` marca la sesión creada para inscribir un factor. La
necesidad de verificar un factor ya existente (`mfa_verification_required`) se
calcula por petición contra la política actual de la organización y no se
almacena, para que un cambio de política o de membresía surta efecto en la
siguiente operación.

### `authorization_requests`

`id`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `prompt`, `max_age`, `neoid_organization`, `identity_id`, `created_at`, `expires_at`, `completed_at`.

### `authorization_codes`

`code_hash` PK, `request_id`, `identity_id`, `organization_id`, `client_id`, `redirect_uri`, `scope`, `nonce`, `code_challenge`, `code_challenge_method`, `auth_time`, `amr` (text[]), `aal`, `session_id`, `expires_at`, `consumed_at`.

### `refresh_token_families`

`id`, `client_id`, `identity_id`, `organization_id`, `session_id`, `created_at`, `revoked_at`, `revoke_reason`.

### `refresh_tokens`

`id`, `family_id`, `token_hash` (unique), `previous_id`, `scope`, `issued_at`, `expires_at`, `used_at`, `revoked_at`.

### `access_token_revocations`

`jti` PK, `expires_at`, `revoked_at`, `reason`.

### `signing_keys`

`kid` PK, `alg`, `public_jwk` (jsonb), `private_key_ciphertext`, `private_key_nonce`, `key_version`, `crypto_version`, `status` (`next`, `current`, `retired`), `created_at`, `activated_at`, `retired_at`.

### `email_settings`

Fila única (`id` boolean). `mode`, `auth`, `host`, `port`, `username`, `from_address`, `tls`, `password_ciphertext`, `password_nonce`, `password_key_version`, `password_crypto_version`, `oauth2_refresh_ciphertext`, `oauth2_refresh_nonce`, `oauth2_refresh_key_version`, `oauth2_refresh_crypto_version`, `oauth2_connected_at`, `updated_at`, `updated_by`. Los pares ciphertext/nonce son ambos nulos o ambos presentes.

### `consents`

`id`, `identity_id`, `client_id`, `organization_id`, `scopes` (text[]), `granted_at`, `revoked_at`.

## Auditoría y operación

### `audit_events`

`id` (bigserial), `occurred_at`, `actor_identity_id`, `organization_id`, `action`, `resource`, `outcome` (`allowed`, `denied`), `request_id`, `metadata` (jsonb), `prev_hash` (bytea), `hash` (bytea).

- Append-only: sin `UPDATE` ni `DELETE`.
- `actor_identity_id` y `organization_id` son referencias históricas sin FK mutable: borrar la entidad no modifica el evento.
- Cadena SHA-256 verificable con `neoid-server audit verify`; `prev_hash` enlaza con el evento anterior y `hash` cubre el contenido canónico.
- Particionado mensual cuando el volumen lo justifique.

### `auth_throttles`

`key` (hash de identificador o IP), `window_start`, `failures`, `locked_until`, `updated_at`.

### `outbox`

`id`, `kind`, `payload` (jsonb), `available_at`, `attempts`, `processed_at`, `last_error`.

## Invariantes

1. Una identidad puede pertenecer a N organizaciones sin duplicar cuenta.
2. Ningún dato de tenant existe sin `organization_id`.
3. Un rol solo se asigna dentro de su organización; los roles de plataforma no se asignan a membresías.
4. Un grupo solo contiene membresías de su organización.
5. Un cliente OAuth pertenece a una aplicación, que pertenece a una organización.
6. Un authorization code se consume una sola vez; su reutilización revoca tokens derivados.
7. La reutilización de un refresh token revoca toda su familia.
8. Las claves privadas nunca se almacenan en claro.
9. La auditoría no se modifica ni se elimina.
10. El último `owner` de una organización no puede eliminarse.
11. Una aplicación solo declara permisos de su namespace `<app>.*`.
12. Un cliente solo solicita scopes incluidos en `client_allowed_scopes`.
13. Los permisos efectivos de un token son la intersección de permisos concedidos, permisos declarados por la aplicación y scopes permitidos y solicitados.

## Retención

| Dato | Retención |
|---|---|
| Sesiones y códigos | Hasta expiración + 30 días |
| Refresh tokens revocados | 90 días |
| Revocaciones de access token | Hasta TTL + margen |
| Auditoría | Configurable; mínimo 1 año por defecto |
| Invitaciones | 30 días |
| Tokens de email | 24 h tras expiración |
