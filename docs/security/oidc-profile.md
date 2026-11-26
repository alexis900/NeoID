# Perfil OpenID Connect

NeoID actúa como OpenID Provider (OP) y Authorization Server OAuth 2.0. Este documento define la superficie propuesta. La decisión de implementación (D2) se ratifica en el gate de M5; hasta entonces el estado es **propuesta**.

## Endpoints

| Endpoint | Ruta |
|---|---|
| Discovery | `/.well-known/openid-configuration` |
| JWKS | `/.well-known/jwks.json` |
| Authorization | `/oauth2/authorize` |
| Token | `/oauth2/token` |
| UserInfo | `/oauth2/userinfo` |
| Revocation | `/oauth2/revoke` |
| RP-initiated logout | `/oauth2/logout` |

No se implementan implicit, hybrid, client credentials ni device code en 0.x.

## Discovery

```json
{
  "issuer": "https://id.example.com",
  "authorization_endpoint": "https://id.example.com/oauth2/authorize",
  "token_endpoint": "https://id.example.com/oauth2/token",
  "userinfo_endpoint": "https://id.example.com/oauth2/userinfo",
  "jwks_uri": "https://id.example.com/.well-known/jwks.json",
  "revocation_endpoint": "https://id.example.com/oauth2/revoke",
  "end_session_endpoint": "https://id.example.com/oauth2/logout",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "subject_types_supported": ["public"],
  "scopes_supported": ["openid", "profile", "email", "offline_access", "neoid.roles", "neoid.permissions"],
  "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "azp", "sid", "email", "email_verified", "name", "locale", "org", "org_id", "roles", "groups", "permissions"]
}
```

`issuer` debe ser una URL absoluta HTTPS sin barra final, configurada de forma explícita.

Los scopes de aplicación (`<app>.*`) se registran por aplicación y cliente; no se enumeran en discovery. Un cliente solo puede solicitar los que tenga en `client_allowed_scopes`.

## Authorization Code + PKCE

1. `GET /oauth2/authorize` con `client_id`, `redirect_uri`, `response_type=code`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256`.
2. Validaciones: cliente activo, redirect exacta, scopes permitidos, PKCE presente, `state` no vacío.
3. Si no hay sesión → login. Si hay varias organizaciones y no se indicó `neoid_organization` → selección.
4. Consentimiento si el cliente lo exige o hay nuevos scopes.
5. `POST /oauth2/authorize/decision` con CSRF → código de un solo uso, 60 s.
6. `POST /oauth2/token` con `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier`.
7. Respuesta: `access_token`, `token_type=Bearer`, `expires_in`, `id_token`, `refresh_token` si `offline_access`, `scope`.

Errores de autorización se devuelven a `redirect_uri` con `error` y `state`. Errores de token se devuelven como JSON `error`, `error_description` sin detalles internos.

## Organización activa

- Parámetro `neoid_organization` (slug) en la authorization request.
- Si la identidad pertenece a una sola organización, se selecciona automáticamente.
- Si pertenece a varias y no se indica, la pantalla de consentimiento permite elegir.
- La pertenencia se revalida en cada refresh; si se revocó, el refresh falla y la familia se revoca.
- Claims `org` (slug) y `org_id` (UUID) reflejan la organización activa.

## Scopes y claims

| Scope | Claims |
|---|---|
| `openid` | `sub`, `auth_time`, `acr`, `amr`, `sid` |
| `profile` | `name`, `locale`, `updated_at` |
| `email` | `email`, `email_verified` |
| `neoid.roles` | `org`, `org_id`, `roles`, `groups` |
| `neoid.permissions` | `permissions` (solo claves de la aplicación solicitante) |
| `offline_access` | Habilita refresh token |

`sub` es el UUID global de la identidad (D5). `acr` refleja el nivel de autenticación; `amr` lista los métodos usados (`pwd`, `totp`). `sid` identifica la sesión del OP para logout.

## Permisos por aplicación

Los permisos de aplicación se definen en el catálogo global con el namespace `<app>.<resource>.<action>` y se declaran en `application_permissions`. Cada permiso se expone como un scope con la misma clave.

Los permisos efectivos de un token son la intersección de los permisos concedidos por roles y grupos, los declarados por la aplicación, los permitidos al cliente y los solicitados en la authorization request. El claim `permissions` solo se incluye si el cliente solicita `neoid.permissions` y nunca contiene permisos de organización ni de otras aplicaciones.

La evaluación y las invariantes están en [ADR-0009](../adr/0009-application-permissions.md). El primer caso de uso es [NeoDNS](../applications/neodns.md).

## ID Token

Claims obligatorios: `iss`, `sub`, `aud`, `exp`, `iat`. Añadidos: `auth_time`, `nonce`, `azp`, `amr`, `acr`, `sid`, `at_hash` y `c_hash` cuando corresponda.

- Firma RS256 con `kid`.
- `aud` = `client_id`.
- `azp` presente cuando hay múltiples audiencias.
- Vida 10 min.
- Sin claims de organización salvo que el scope los solicite.

## Access Token

- JWT RS256 con `typ: at+jwt` (RFC 9068).
- `iss`, `sub`, `aud`, `client_id`, `scope`, `org_id`, `sid`, `jti`, `iat`, `exp`.
- `permissions` cuando el cliente solicita `neoid.permissions`; contiene solo las claves efectivas de esa aplicación.
- Vida 10 min.
- `aud` identifica la API o recurso; por defecto, el propio NeoID.
- Revocación explícita mediante `jti` en `access_token_revocations`.

## Refresh Token

- Opaco, 256 bits, hash en BD, rotación en cada uso.
- Familia por cliente + identidad + organización + sesión.
- Reutilización de un token ya usado → revocar familia, sesión y tokens derivados; evento `oidc.refresh.reused`.
- Vida 30 días, renovable mientras la sesión y la membresía sigan activas.
- `offline_access` obligatorio para emitirlo.

## UserInfo

- `GET` y `POST` con `Authorization: Bearer`.
- Valida firma, `iss`, `aud`, `exp` y `jti` revocado.
- Devuelve claims según scopes del token.
- No devuelve datos de otras organizaciones.

## Revocación

`POST /oauth2/revoke` con `token` y `token_type_hint`.

- Refresh token → revoca la familia completa.
- Access token → añade `jti` a la denylist hasta `exp`.
- Respuesta 200 aunque el token no exista (RFC 7009).
- Autenticación de cliente según su tipo.

## Logout

`GET/POST /oauth2/logout` con `id_token_hint` y `post_logout_redirect_uri`.

- Valida el `id_token_hint` y la URI registrada.
- Termina la sesión SSO y revoca familias asociadas.
- Sin `post_logout_redirect_uri` válida, muestra confirmación y no redirige.

## Seguridad del protocolo

- PKCE S256 obligatorio para todos los clientes.
- `state` y `nonce` obligatorios en la authorization request.
- Código de un solo uso, 60 s, ligado a cliente, redirect y `code_verifier`.
- Reutilización de código → revocar tokens emitidos y auditar.
- Redirect URIs exactas; sin comodines.
- `Cache-Control: no-store` en token, userinfo y consentimiento.
- Sin tokens en query strings.
- Errores sin filtrar si el cliente o la redirect son inválidos: se muestra página local, nunca se redirige.

## Conformidad

El arnés de pruebas usará `openidconnect` 4.1.0 como RP contra una instancia en proceso:

1. Discovery y JWKS.
2. Code + PKCE completo.
3. `code_verifier` incorrecto.
4. `nonce` incorrecto.
5. Redirect no registrada.
6. Código reutilizado.
7. Refresh rotation y reutilización.
8. UserInfo con y sin scope.
9. Revocación.
10. Logout con y sin `id_token_hint`.

Se valorará una suite externa de conformidad antes de 1.0.

## Decisiones abiertas

| ID | Decisión | Estado |
|---|---|---|
| D2 | Implementación del OP sobre JOSE + arnés | Se ratifica en M5 |
| D3 | Access token JWT + denylist vs opaco | Se ratifica en M5 |
| D5 | `sub` global vs pairwise | Global por ahora; revisión antes de 1.0 |
