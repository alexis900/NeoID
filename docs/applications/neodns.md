# NeoDNS

- **Estado:** Implementado — cliente OIDC registrado y contrato alineado con NeoDNS 0.5.0
- **Aplicación:** `neodns`
- **Organización:** `homelab`
- **Issue:** [#72](https://github.com/alexis900/NeoID/issues/72), [#204](https://github.com/alexis900/NeoID/issues/204)
- **ADR:** [0009](../adr/0009-application-permissions.md)
- **Fuente complementaria:** [Registro en NeoID](https://github.com/alexis900/NeoDNS/blob/main/docs/neoid-registration.md)

## Rol en el ecosistema

NeoDNS gestiona las zonas y los registros DNS del homelab. Delega la autenticación en NeoID mediante OpenID Connect y recibe autorización mediante permisos por aplicación. NeoDNS no mantiene usuarios, contraseñas ni sesiones propias.

## Registro de la aplicación

| Campo | Valor |
|---|---|
| `slug` | `neodns` (inmutable) |
| `name` | `NeoDNS` |
| `organization` | `homelab` |
| `access_policy` | `roles` |
| `client_id` | `neodns` |
| `client_type` | `confidential` (`client_secret_basic`; NeoID también acepta `client_secret_post`) con PKCE `S256` obligatorio |
| `redirect_uri` | `https://neodns.home.arpa:8444/v1/auth/callback`, `https://10.0.1.10:8444/v1/auth/callback` (coincidencia exacta) |
| `post_logout_redirect_uri` | `https://neodns.home.arpa:8444/`, `https://10.0.1.10:8444/` |
| `scopes` | `openid profile email offline_access neoid.permissions` + los once `neodns.*` |

NeoDNS tiene backend y guarda el secreto en `deploy/secrets/oidc_client_secret`; por eso el cliente es confidencial. El secreto se muestra una sola vez al crear el cliente en la consola y solo vive en el backend y en el fichero de secretos. La migración `0028` sembró un cliente público para el primer despliegue LAN y `0033` lo retira si nunca se usó; si la base de datos ya tiene un cliente público en uso, se mantiene para no romper el despliegue y se registra el confidencial desde la consola. No se admiten comodines ni coincidencias parciales.

## Permisos

| Permiso / scope | Descripción |
|---|---|
| `neodns.zone.read` | Listar y consultar zonas |
| `neodns.zone.write` | Crear, actualizar y eliminar zonas |
| `neodns.record.read` | Listar y consultar registros |
| `neodns.record.write` | Crear, actualizar y eliminar registros |
| `neodns.settings.read` | Consultar la configuración de NeoDNS |
| `neodns.settings.write` | Modificar la configuración de NeoDNS |
| `neodns.services.read` | Abrir la vista de servicios y su estado básico |
| `neodns.publication.read` | Ver publicación, drift, agente y estado por zona |
| `neodns.publication.retry` | Forzar la reaplicación del snapshot |
| `neodns.publication.control` | Congelar, reanudar y controlar el agente |
| `neodns.admin` | Administración avanzada de la aplicación |

El catálogo es el de `neodns-core::permissions` (`Permission::ALL`). Cada permiso se expone como un scope OAuth con la misma clave. `neoid.permissions` activa el claim `permissions` del access token con las claves efectivas de la aplicación, sin necesidad de pedir cada scope por separado; NeoDNS lo exige al validar su configuración.

## Roles

Los roles son de la organización `homelab` y se asignan mediante el motor de autorización de NeoID.

| Rol | Permisos |
|---|---|
| `neodns-viewer` | `neodns.zone.read`, `neodns.record.read`, `neodns.settings.read`, `neodns.services.read`, `neodns.publication.read` |
| `neodns-editor` | `neodns-viewer` + `neodns.zone.write`, `neodns.record.write` |
| `neodns-admin` | `neodns-editor` + `neodns.settings.write`, `neodns.publication.retry`, `neodns.publication.control`, `neodns.admin` |

Con `access_policy = roles`, solo los miembros con al menos uno de estos roles pueden completar la autorización. La pertenencia y los roles se revalidan en cada refresh. La matriz está replicada en `neodns-core::permissions::role_permissions` para tests y documentación.

## Flujo

1. NeoDNS inicia `/oauth2/authorize` con `response_type=code`, PKCE `S256`, `state`, `nonce`, `neoid_organization=homelab` y todo el catálogo `neodns.*`.
2. NeoID autentica al usuario, resuelve la membresía activa y comprueba la política de acceso de la aplicación.
3. NeoID calcula los permisos efectivos y muestra el consentimiento con los scopes solicitados.
4. NeoID devuelve un código de un solo uso; NeoDNS lo canjea en `/oauth2/token` con `client_secret_basic` y PKCE.
5. NeoDNS valida el access token con JWKS y comprueba `iss`, `aud`, `exp` y `jti` revocado vía UserInfo.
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
  "scope": "openid profile email neoid.permissions neodns.zone.read neodns.record.read neodns.services.read neodns.publication.read neodns.settings.read",
  "permissions": [
    "neodns.publication.read",
    "neodns.record.read",
    "neodns.services.read",
    "neodns.settings.read",
    "neodns.zone.read"
  ],
  "amr": ["pwd"],
  "aal": 1,
  "jti": "0190f2f4-0000-7000-8000-000000000003",
  "iat": 1795690000,
  "exp": 1795690600
}
```

El claim `permissions` solo contiene claves de NeoDNS. No incluye permisos de organización ni de otras aplicaciones.

## Criterios de aceptación de la implementación

- [x] Migración con `application_permissions`, scopes y seed de NeoDNS (`0028`, completada por `0032`).
- [x] Roles `neodns-viewer`, `neodns-editor` y `neodns-admin` con la matriz de `neodns-core::permissions`.
- [x] Cliente OAuth con redirect URIs exactas y scopes permitidos.
- [x] Endpoint o flujo que emite `permissions` cuando se solicita `neoid.permissions` (M6).
- [x] Tests cross-tenant: una identidad de otra organización no puede autorizar la aplicación (M6).
- [x] Registro concreto de NeoDNS con sus URIs y cliente.
- [x] Auditoría de creación de aplicación, concesión de roles y denegaciones.
