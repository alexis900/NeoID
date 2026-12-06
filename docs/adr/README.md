# Decisiones de arquitectura

Cada ADR registra una decisión con su contexto, alternativas y consecuencias. Una decisión aceptada solo se cambia con otro ADR que la sustituya.

| ADR | Decisión | Estado |
|---|---|---|
| [0001](0001-modular-monolith.md) | Monolito modular con crates por dominio | Aceptado |
| [0002](0002-multi-tenancy.md) | Multi-organización con esquema compartido | Aceptado |
| [0003](0003-neoui-boundary.md) | Frontera con NeoUI | Aceptado |
| [0004](0004-oidc-provider.md) | NeoID como proveedor OIDC | Aceptado |
| [0005](0005-versioning-and-release.md) | Versionado y release | Aceptado |
| [0006](0006-configuration-and-secrets.md) | Configuración validada y secretos por fichero | Aceptado |
| [0007](0007-deployment-topology.md) | Despliegue en un host con Compose | Aceptado |
| [0008](0008-tenant-scope-location.md) | `TenantScope` vive con las membresías | Aceptado |
| [0009](0009-application-permissions.md) | Permisos por aplicación | Aceptado |
| [0010](0010-email-oauth2.md) | OAuth2 para el correo saliente | Aceptado |
| [0011](0011-oidc-poc-and-d2-d3.md) | PoC OIDC y ratificación D2/D3 | Aceptado |
| [0012](0012-apache-2.0-license.md) | Licencia Apache-2.0 | Aceptado |
| [0013](0013-throttle-in-memory.md) | Throttle en memoria hasta 1.0 | Sustituido por 0016 |
| [0014](0014-csp-style-inline.md) | CSP con `style-src 'unsafe-inline'` | Aceptado |
| [0015](0015-audit-hash-chain.md) | Cadena de hashes de auditoría en M7 | Implementado |
| [0016](0016-persistent-throttle.md) | Throttle persistente en PostgreSQL | Aceptado |
| [0017](0017-key-rotation.md) | Rotación de claves de firma y master key | Aceptado |
| [0018](0018-master-key-versioning.md) | Versionado de la master key y recifrado | Aceptado |
| [0019](0019-webauthn-passkeys.md) | Passkeys WebAuthn como segundo factor | Aceptado |

## Convención

- Numeración secuencial de cuatro dígitos y título en kebab-case.
- Estados: propuesto, aceptado, sustituido o rechazado.
- Fecha de la decisión, no de la última edición.
- Un ADR sustituido conserva el texto y enlaza al que lo reemplaza.
