# Perfil OpenID Connect

NeoID actúa como OpenID Provider (OP) y Authorization Server OAuth 2.0. Este documento describe el contrato implementado en M6. Las decisiones D2 (JOSE + arnés) y D3 (access token JWT con denylist) quedan ratificadas por este perfil y por las pruebas de conformidad.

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
| Consentimiento (consulta) | `/v1/oauth/consent/{request_id}` |
| Consentimiento (decisión) | `/v1/oauth/consent/{request_id}` |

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
  "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "acr", "amr", "sid", "email", "email_verified", "name", "locale", "org", "org_id", "roles", "groups", "permissions"]
}
```

`issuer` debe ser una URL absoluta HTTPS sin barra final, configurada de forma explícita. Las claves de firma se persisten cifradas con la master key (formato v2: HKDF-SHA-256 y AAD=`kid`) y sobreviven a reinicios y a varias instancias. `neoid-server keys rotate` rota el material de firma, publica el solapamiento en JWKS durante un día y permite verificar tokens anteriores. La master key se rota con versiones por fila: `neoid-server keys reencrypt` migra firma, TOTP y correo, y `neoid-server keys verify` comprueba el resultado. Ver [ADR-0017](../adr/0017-key-rotation.md) y [ADR-0018](../adr/0018-master-key-versioning.md).

Los scopes de aplicación (`<app>.*`) se registran por aplicación y cliente; no se enumeran en discovery. Un cliente solo puede solicitar los que tenga en `client_allowed_scopes`.

## Authorization Code + PKCE

1. `GET /oauth2/authorize` con `client_id`, `redirect_uri`, `response_type=code`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method=S256` y, opcionalmente, `neoid_organization`.
2. Validaciones: cliente activo, redirect exacta, scopes permitidos, PKCE presente, `state` y `nonce` no vacíos.
3. Si no hay sesión, el navegador vuelve a la consola con `continue` y, tras el login, retoma la petición.
4. Si hay varias organizaciones y no se indicó `neoid_organization`, la consola muestra el selector y reintenta con la organización elegida.
5. Consentimiento si el cliente lo exige (`prompt=consent`) o si hay scopes nuevos.
6. `POST /v1/oauth/consent/{request_id}` con `{"allow": true}` emite un código de un solo uso de 60 s. La denegación redirige con `error=access_denied`.
7. `POST /oauth2/token` con `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, `code_verifier` y, si es confidencial, el secreto por Basic o en el cuerpo.
8. Respuesta: `access_token`, `token_type=Bearer`, `expires_in`, `id_token`, `refresh_token` si `offline_access`, `scope`.

Errores de autorización se devuelven a `redirect_uri` con `error` y `state` solo si el cliente y la redirect son válidos. Si la redirect no está registrada, se responde `400` local y nunca se redirige.

El código se consume de forma atómica. Un segundo canje, un `code_verifier` incorrecto o una `redirect_uri` distinta devuelven `invalid_grant`.

## Organización activa

- Parámetro `neoid_organization` (slug) en la authorization request.
- Si la identidad pertenece a una sola organización, se selecciona automáticamente.
- Si pertenece a varias y no se indica, la consola permite elegir.
- La pertenencia se revalida en cada refresh; si se revocó, el refresh falla y la familia se revoca.
- Claims `org` (slug) y `org_id` (UUID) reflejan la organización activa.

## Scopes y claims

| Scope | Claims |
|---|---|
| `openid` | `sub`, `auth_time`, `acr`, `amr`, `sid` |
| `profile` | `name`, `locale` |
| `email` | `email`, `email_verified` |
| `neoid.roles` | `roles` (claves de rol), `groups` (slugs de grupo) |
| `neoid.permissions` | `permissions` (claves efectivas de la aplicación solicitante) |
| `offline_access` | Habilita refresh token |

`sub` es el UUID global de la identidad (D5). `acr` refleja el nivel de autenticación (`urn:neoid:aal1`, `urn:neoid:aal2`); `amr` lista los métodos usados (`pwd`, `totp`, `recovery`). `sid` identifica la sesión del OP para logout.

Antes de emitir un código, `/oauth2/authorize` evalúa `mfa_required` de la organización que el flujo resolverá: el slug `neoid_organization`, la organización activa o la única membresía activa. Una sesión `aal=1` recibe `access_denied`/403 en lugar de un código para una organización que exige segundo factor. `max_age` y `prompt=login` fuerzan una autenticación nueva; `prompt=none` sin sesión devuelve `login_required` al `redirect_uri` validado. El consentimiento se reclama de forma atómica (`completed_at IS NULL`) y el canje (incluido refresh) vuelve a comprobar membresía y política, de modo que un cambio durante la ventana de 10 minutos no emite tokens `aal1`.

La política global de `platform_admin` se aplica con la misma puerta: un administrador sin factor no obtiene código, no puede canjearlo y no puede refrescar; con factor y `aal=1` recibe `step-up required`. La familia de refresh persiste `auth_time`, `amr` y `aal` del código; `auth_time` procede de `sessions.last_authenticated_at` de la sesión, no del instante de emisión, y se recalcula en el canje y el refresh. El refresh usa el `aal`/`amr` actuales de la sesión y revoca la familia y la sesión si la política deja de cumplirse. Dos refresh concurrentes reclaman el token con un `UPDATE` condicional: solo uno rota; un reintento dentro de 2 s se rechaza sin cerrar la sesión y una reutilización posterior revoca la familia. UserInfo reevalúa la política de admin y rechaza tokens de una sesión restringida.

Los claims de organización (`org`, `org_id`) se incluyen siempre que haya una organización activa. Los permisos y roles solo se incluyen si el cliente pidió el scope correspondiente.

## Permisos por aplicación

Los permisos de aplicación se definen en el catálogo global con el namespace `<app>.<resource>.<action>` y se declaran en `application_permissions`. Cada permiso se expone como un scope con la misma clave. El slug no puede ser un namespace reservado (`platform`, `org`, `neoid`, `openid`, `profile`, `email`, `offline_access`) ni una categoría de permisos existente, y una clave preexistente no se reutiliza ni se concede al `owner`.

Los permisos efectivos de una aplicación son la intersección de los permisos concedidos por roles y grupos activos, los declarados por la aplicación y los permitidos al cliente en `client_allowed_scopes`. Al solicitar `neoid.permissions`, el claim `permissions` contiene ese conjunto completo: no hace falta pedir además cada scope de permiso. Sin `neoid.permissions`, el claim solo incluye los permisos cuyo scope se pidió explícitamente, que es el comportamiento anterior. En ambos casos el claim se limita a la aplicación solicitante y nunca contiene permisos de organización ni de otras aplicaciones.

La evaluación y las invariantes están en [ADR-0009](../adr/0009-application-permissions.md). El primer caso de uso es [NeoDNS](../applications/neodns.md); el registro es genérico y admite cualquier número de aplicaciones por organización.

## ID Token

Claims obligatorios: `iss`, `sub`, `aud`, `exp`, `iat`. Añadidos: `auth_time`, `nonce`, `amr`, `acr`, `sid`, `org`, `org_id` y, según scope, `name`, `email`, `email_verified`, `locale`, `roles`, `groups`.

- Firma RS256 con `kid` y clave persistida.
- `aud` = `client_id`.
- Vida igual a la del access token (10 min por defecto).
- `azp` y `at_hash`/`c_hash` no se emiten mientras haya una sola audiencia y el flujo sea code.

## Access Token

- JWT RS256 con `typ: at+jwt` (RFC 9068).
- `iss`, `sub`, `aud`, `client_id`, `scope`, `org`, `org_id`, `sid`, `jti`, `iat`, `exp`, `amr`, `aal`, `acr`, `auth_time`.
- `permissions` con las claves efectivas de esa aplicación cuando el cliente solicita `neoid.permissions`; sin ese scope solo aparecen los permisos pedidos explícitamente. Siempre se emite como array, posiblemente vacío.
- `roles` y `groups` cuando el cliente solicita `neoid.roles`.
- Vida 10 min por defecto, configurable por cliente.
- `aud` es el `client_id` de la aplicación; cada aplicación valida el suyo.
- Revocación explícita mediante `jti` en `access_token_revocations`.
- UserInfo comprueba además que la sesión siga viva (`revoked_at`, idle y caducidad absoluta), de modo que el logout, la inactividad y la revocación de sesión invalidan el acceso.
- El canje, refresh y UserInfo exigen `idle_expires_at > now()`. El refresh no desliza el idle: una aplicación que solo refresca no mantiene viva una sesión inactiva; el usuario debe volver a autenticarse.

## Refresh Token

- Opaco, 256 bits, hash en BD, rotación en cada uso.
- Familia por cliente + identidad + organización + sesión.
- Reutilización de un token ya usado → revoca la familia, la sesión y el acceso derivado; evento `oidc.refresh.reused`.
- La reclamación del refresh es un `UPDATE ... WHERE used_at IS NULL ... RETURNING`; dos peticiones concurrentes no generan dos ramas. Un fallo de emisión revoca la familia y la sesión se revalida antes de responder.
- Vida 30 días, renovable mientras la sesión y la membresía sigan activas.
- `offline_access` obligatorio para emitirlo.

## UserInfo

- `GET` con `Authorization: Bearer`.
- Valida firma, `iss`, `exp`, `jti` revocado y sesión viva.
- Devuelve claims según scopes del token.
- No devuelve datos de otras organizaciones.

## Revocación

`POST /oauth2/revoke` con `token`, `token_type_hint` y autenticación de cliente (Basic o `client_id`/`client_secret` en el cuerpo).

- Refresh token → revoca la familia completa.
- Access token → añade `jti` a la denylist hasta `exp`.
- El token debe pertenecer al cliente autenticado; una discrepancia se responde `200` sin efecto para no permitir sondear tokens.
- Respuesta 200 aunque el token no exista (RFC 7009).

## Logout

`GET /oauth2/logout` con `id_token_hint` y `post_logout_redirect_uri`.

- Valida el `id_token_hint` y la URI registrada.
- Termina la sesión SSO y revoca las familias de refresh asociadas.
- Sin `post_logout_redirect_uri` responde `204`; con una URI no registrada responde `400`.

## Seguridad del protocolo

- PKCE S256 obligatorio para todos los clientes.
- `state` y `nonce` obligatorios en la authorization request.
- Código de un solo uso, 60 s, ligado a cliente, redirect y `code_verifier`.
- Redirect URIs exactas; sin comodines ni fragmentos.
- `Cache-Control: no-store` en token, userinfo y consentimiento.
- Sin tokens en query strings.
- Errores sin filtrar si el cliente o la redirect son inválidos: se muestra página local, nunca se redirige.
- CSRF obligatorio en la decisión de consentimiento; las rutas de token y revocación usan autenticación de cliente.

## Conformidad

El arnés `crates/neoid-api/tests/oidc_api.rs` levanta el router completo sobre PostgreSQL y cubre:

1. Discovery y JWKS; el documento se deserializa con `openidconnect` 4.1 y el ID token se valida con su `IdTokenVerifier` (firma, `iss`, `aud` y `nonce`).
2. Code + PKCE completo para dos aplicaciones distintas, con audiencias y permisos separados.
3. `code_verifier` incorrecto.
4. `nonce` incorrecto (validado por el RP).
5. Redirect no registrada y redirect distinta en el canje.
6. Código reutilizado.
7. Refresh rotation y reutilización: revoca familia, sesión y acceso.
8. UserInfo con y sin scope, y tras revocación.
9. Revocación ligada al cliente propietario.
10. Logout con `id_token_hint` y URI registrada.
11. Cross-tenant: una identidad de otra organización no puede autorizar la aplicación.

Se valorará una suite externa de conformidad antes de 1.0.

## Decisiones abiertas

| ID | Decisión | Estado |
|---|---|---|
| D2 | Implementación del OP sobre JOSE + arnés | Ratificada en M6 |
| D3 | Access token JWT + denylist vs opaco | Ratificada en M6 |
| D5 | `sub` global vs pairwise | Global por ahora; revisión antes de 1.0 |
