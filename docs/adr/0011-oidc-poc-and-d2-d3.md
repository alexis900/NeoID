# ADR-0011: Prueba de concepto OIDC y ratificación de D2/D3

- **Estado:** Aceptado y ratificado en M6 (0.5.0)
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

D2 propone implementar el proveedor OIDC sin una librería de OP madura, usando JOSE y tipos propios más un arnés de conformidad. D3 propone access tokens JWT RS256 `at+jwt` con `jti` para una denylist y TTL corto. M5 debe demostrar que ambas decisiones son viables antes de construir M6.

## Prueba de concepto

`neoid-oidc` incluye una prueba en proceso que cubre los invariantes de los que dependen D2 y D3:

- Authorization Code de un solo uso; se consume incluso si el verifier es incorrecto, sin oráculo de reintento.
- PKCE S256 obligatorio y comparación del challenge.
- `state` devuelto al cliente y `nonce` obligatorio en la petición.
- ID token con `nonce`, `aud`, `iss`, `auth_time`, `amr`, `acr` y `sid`.
- Access token JWT RS256 con `typ: at+jwt`, `kid`, `aud`, `jti`, `scope`, `permissions`, `amr`, `acr` y `sid`.
- Discovery con `code_challenge_methods_supported: ["S256"]` y JWKS con la clave pública.
- Rechazo de tokens manipulados y de nonce incorrecto.

La prueba no levanta todavía los endpoints HTTP ni usa un cliente `openidconnect` real: eso forma parte del arnés de conformidad de M6.

## Decisión

- **D2: aceptada con condiciones.** Se implementará el OP con JOSE (`jsonwebtoken`/`rsa`), tipos propios y un arnés de conformidad. Antes de cerrar M6 deben pasar los casos negativos de PKCE, nonce, código reutilizado, redirect exacto y refresh rotation.
- **D3: aceptada.** Access token JWT RS256 `at+jwt`, TTL de 10 minutos, `jti` único y denylist para revocación explícita. La denylist y la rotación de claves se implementan en M6/M7.

## Consecuencias

- M6 puede empezar sin bloquearse por la elección de librería de OP.
- La validación offline de tokens por las aplicaciones queda justificada.
- El riesgo residual es que la prueba en proceso no cubre interoperabilidad HTTP real; el arnés de M6 es obligatorio antes de la puerta.
- Si el arnés encuentra incompatibilidades, se reabrirá D2 con un ADR que valore alternativas.

## Ratificación en M6

El arnés HTTP `crates/neoid-api/tests/oidc_api.rs` levanta el router completo sobre PostgreSQL y pasa los casos exigidos: PKCE, nonce, código reutilizado, redirect exacto, reutilización de refresh y flujo completo validado con `openidconnect` 4.1. D2 y D3 quedan ratificadas; la rotación de claves se completa en M7.

## Referencias

- [D2/D3](../decisions.md)
- [Perfil OIDC](../security/oidc-profile.md)
- [ADR-0009](0009-application-permissions.md)
