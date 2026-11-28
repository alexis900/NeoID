# NeoDNS

- **Estado:** Diseño — NeoID ofrece el flujo OIDC desde M6; el registro concreto de NeoDNS queda pendiente
- **Aplicación:** `neodns`
- **Organización:** `homelab`
- **Issue:** [#72](https://github.com/alexis900/NeoID/issues/72)
- **ADR:** [0009](../adr/0009-application-permissions.md)

## Rol en el ecosistema

NeoDNS gestiona las zonas y los registros DNS del homelab. Delega la autenticación en NeoID mediante OpenID Connect y recibe autorización mediante permisos por aplicación. NeoDNS no mantiene usuarios, contraseñas ni sesiones propias.

## Registro de la aplicación

| Campo | Valor |
|---|---|
| `slug` | `neodns` (inmutable) |
| `name` | `NeoDNS` |
| `organization` | `homelab` |
| `access_policy` | `roles` |
| `client_id` | `neodns` (TBD al crear el cliente) |
| `client_type` | TBD: `confidential` si NeoDNS tiene backend; `public` + PKCE si es una SPA |
| `redirect_uri` | TBD — coincidencia exacta; ejemplo `https://neodns.home.arpa/oauth2/callback` |
| `post_logout_redirect_uri` | TBD — ejemplo `https://neodns.home.arpa/` |
| `scopes` | `openid profile email neoid.permissions` + todos los `neodns.*` |

El hostname final, el tipo de cliente y las URIs exactas quedan pendientes. No se admiten comodines ni coincidencias parciales.

## Permisos

| Permiso / scope | Descripción |
|---|---|
| `neodns.zone.read` | Listar y consultar zonas |
| `neodns.zone.write` | Crear, actualizar y eliminar zonas |
| `neodns.record.read` | Listar y consultar registros |
| `neodns.record.write` | Crear, actualizar y eliminar registros |
| `neodns.settings.read` | Consultar la configuración de NeoDNS |
| `neodns.settings.write` | Modificar la configuración de NeoDNS |
| `neodns.admin` | Administración avanzada de la aplicación |

Cada permiso se expone como un scope OAuth con la misma clave. `neoid.permissions` solicita el claim `permissions` en el access token.

## Roles

Los roles son de la organización `homelab` y se asignan mediante el motor de autorización de NeoID.

| Rol | Permisos |
|---|---|
| `neodns-viewer` | `neodns.zone.read`, `neodns.record.read`, `neodns.settings.read` |
| `neodns-editor` | `neodns-viewer` + `neodns.zone.write`, `neodns.record.write` |
| `neodns-admin` | `neodns-editor` + `neodns.settings.write`, `neodns.admin` |

Con `access_policy = roles`, solo los miembros con al menos uno de estos roles pueden completar la autorización. La pertenencia y los roles se revalidan en cada refresh.

## Flujo

1. NeoDNS inicia `/oauth2/authorize` con `response_type=code`, PKCE `S256`, `state`, `nonce`, `neoid_organization=homelab` y los scopes necesarios.
2. NeoID autentica al usuario, resuelve la membresía activa y comprueba la política de acceso de la aplicación.
3. NeoID calcula los permisos efectivos y muestra el consentimiento con los scopes solicitados.
4. NeoID devuelve un código de un solo uso; NeoDNS lo canjea en `/oauth2/token`.
5. NeoDNS valida el access token con JWKS y comprueba `iss`, `aud`, `exp` y, si aplica, la denylist de `jti`.
6. NeoDNS aplica sus propias reglas de recurso: un permiso de escritura no permite operar fuera de las zonas del tenant.

## Ejemplo de access token

```json
{
  "iss": "https://id.example.com",
  "sub": "0190f2f4-0000-7000-8000-000000000001",
  "aud": "neodns",
  "client_id": "neodns",
  "org": "homelab",
  "org_id": "0190f2f4-0000-7000-8000-000000000002",
  "scope": "openid profile email neoid.permissions neodns.zone.read neodns.record.read",
  "permissions": ["neodns.zone.read", "neodns.record.read"],
  "amr": ["pwd"],
  "aal": 1,
  "jti": "0190f2f4-0000-7000-8000-000000000003",
  "iat": 1795690000,
  "exp": 1795690600
}
```

El claim `permissions` solo contiene claves de NeoDNS. No incluye permisos de organización ni de otras aplicaciones.

## Decisiones abiertas

- Hostname y URIs exactas de redirección.
- Cliente confidencial con backend o cliente público SPA; ambos con PKCE.
- Si las operaciones de borrado necesitan permisos separados de `write`.
- Si NeoDNS necesita un permiso de lectura de logs de consultas (`neodns.query.read`).
- Si `neodns.admin` es un permiso propio o solo un rol que agrupa los anteriores.

## Criterios de aceptación de la implementación

- [ ] Migración con `application_permissions`, scopes y seed de NeoDNS.
- [ ] Roles `neodns-viewer`, `neodns-editor` y `neodns-admin` con sus permisos.
- [ ] Cliente OAuth con redirect URIs exactas y scopes permitidos.
- [x] Endpoint o flujo que emite `permissions` cuando se solicita `neoid.permissions` (M6).
- [x] Tests cross-tenant: una identidad de otra organización no puede autorizar la aplicación (M6).
- [ ] Registro concreto de NeoDNS con sus URIs y cliente.
- [ ] Auditoría de creación de aplicación, concesión de roles y denegaciones.
