# Decisiones

Registro de decisiones abiertas y cerradas. Las decisiones de arquitectura con contexto amplio viven como ADR; aquí se mantiene el estado y el punto de ratificación.

## Estado

| ID | Decisión | Estado | Recomendación | Punto de cierre |
|---|---|---|---|---|
| D1 | Reescritura de NeoUI en el repositorio actual | **Aceptada** | Tag `archive/0.1.0` + rama `rewrite/0.1.0` | M0 |
| D2 | Implementación del OP OIDC sin librería madura | **Ratificada** | JOSE + tipos propios + arnés de conformidad; ADR-0011 y pruebas de M6 | M6 |
| D3 | Formato del access token | **Ratificada** | JWT RS256 `at+jwt` + denylist `jti`; ADR-0011 y pruebas de M6 | M6 |
| D4 | RLS como endurecimiento | Abierta | App-level en 0.x; RLS como puerta de 1.0 | 1.0 |
| D5 | `sub` global o pairwise | Abierta | Global estable; revisar antes de 1.0 | 1.0 |
| D6 | Email saliente | Abierta | SMTP con `lettre` + `askama`; sin SaaS obligatorio | M3 |
| D7 | Store de sesiones y rate limit | **Aceptada** | Sesiones y throttle en PostgreSQL; sin Redis | M3 |
| D8 | Estrategia de ramas | **Aceptada** | `main` + ramas cortas + tags; rama de fase `dev/mN` solo si el hito necesita integración | M1 |
| D9 | Master key | Abierta | Fichero 0400 o Docker secret | M7 |
| D10 | Idiomas de la consola | Abierta | Copy externalizada; primer locale `es` | M8 |
| D11 | Registro de usuarios | Abierta | Solo por invitación en 0.x | M2 |
| D12 | Passkeys/WebAuthn | **Aceptada** | Segundo factor con `webauthn-rs`; passwordless en fase posterior; ADR-0019 | 0.6.0 |
| D13 | Licencia | **Aceptada** | Apache-2.0; NeoUI también Apache-2.0 desde 0.1.7 | Release |
| D14 | `sqlx` 0.9.1 vs 0.8.x | Abierta | Validar en M1; fijar 0.8.x si hay fricción | M1 |
| D15 | Integración LDAP | **Aplazada** | Pasarela de solo lectura después de 1.0; nunca servidor LDAP ni unión a dominio | Post-1.0 |
| D16 | Permisos por aplicación | **Aceptada** | Catálogo global namespaced + `application_permissions`; scopes 1:1 y roles de organización | M6 |

## D1 — NeoUI desde cero

Se reescribe en el repositorio `alexis900/NeoUI`, conservando historial mediante un tag de archivo. No se crea un repositorio nuevo. El 0.1.0 anterior no se consume.

**Consecuencia:** M0 es prerequisito de la consola, no del backend.

## D2 — Proveedor OIDC

No existe una librería Rust madura de OP. Se implementa la superficie con JOSE y un arnés de conformidad. La PoC de M5 valida código de un solo uso, PKCE S256, nonce, state, JWT RS256 y JWKS; el flujo HTTP completo y la conformidad con `openidconnect` quedan para M6. Ver [ADR-0011](adr/0011-oidc-poc-and-d2-d3.md).

**Si el arnés de M6 falla:** se abre un ADR nuevo con alternativas y se replantea el alcance.

## D3 — Access token

JWT firmado permite validación offline por las aplicaciones, que es el caso de uso principal. La revocación inmediata se cubre con denylist `jti` para los casos explícitos y con TTL corto para el resto. Ratificada con la PoC de [ADR-0011](adr/0011-oidc-poc-and-d2-d3.md); `jti` y la validación RS256 están cubiertos.

**Trade-off:** un token opaco permitiría revocación total inmediata a cambio de introspección en cada petición y más carga en NeoID.

## D4 — RLS

El aislamiento se garantiza en aplicación con `TenantScope`, claves compuestas y tests. RLS exige fijar el tenant por transacción y complica el pool. Se evaluará antes de 1.0 con una medición de coste y una prueba de concepto.

## D7 — Rate limit

Las sesiones viven en PostgreSQL. El throttle de autenticación, MFA y recuperación también vive en PostgreSQL (`throttle_entries`, claves SHA-256 de cuenta e IP, ventana y bloqueo atómicos). Dos instancias comparten el estado y un reinicio no borra los bloqueos. Ver [ADR-0016](adr/0016-persistent-throttle.md).

## D12 — Passkeys/WebAuthn

Se implementan como segundo factor después de la contraseña, reutilizando
`mfa_challenges` y exigiendo user verification. `webauthn-rs 0.6.2` ejecuta las
ceremonias y el estado se guarda en servidor; las credenciales viven en
`neoid-identity`. La configuración de RP es independiente del issuer y la
función queda deshabilitada si falta. El login passwordless con credenciales
residentes se pospone. Ver [ADR-0019](adr/0019-webauthn-passkeys.md).

## D13 — Licencia

NeoID se distribuye bajo Apache License 2.0. Es una licencia permisiva con concesión explícita de patentes, cláusula de marca y términos de contribución claros; permite uso comercial, despliegue interno y derivados sin copyleft. Es el estándar de facto en proveedores de identidad open source.

El código original de este repositorio queda cubierto; las dependencias conservan sus licencias. NeoUI vive en otro repositorio y también se distribuye bajo Apache-2.0 desde la versión 0.1.7; el submódulo de NeoID apunta a ese tag.

La decisión completa está en [ADR-0012](adr/0012-apache-2.0-license.md). Las distribuciones (imagen y bundle web) deben incluir una copia de `LICENSE`.

## D16 — Permisos por aplicación

Los permisos de aplicación viven en el catálogo global con el namespace `<app>.<resource>.<action>` y se declaran por aplicación en `application_permissions`. Cada permiso se expone como un scope con la misma clave. Los roles siguen siendo de organización y los permisos efectivos se filtran por aplicación, cliente y scopes solicitados.

La decisión completa, alternativas y consecuencias están en [ADR-0009](adr/0009-application-permissions.md). El primer caso de uso es [NeoDNS](applications/neodns.md).

## Proceso

1. Toda decisión nueva se añade aquí con estado `Abierta`.
2. Si afecta a arquitectura, se crea un ADR.
3. Al cerrarse, se actualiza el estado, la fecha y la justificación.
4. Una decisión cerrada solo se reabre con un ADR que explique el cambio.
