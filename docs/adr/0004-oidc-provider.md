# ADR-0004: Implementación del OpenID Provider

- **Estado:** Propuesto — se ratifica en el gate de M5
- **Fecha:** 2026-11-19
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID debe actuar como OpenID Provider y Authorization Server OAuth 2.0. La auditoría de librerías Rust encontró:

| Crate | Versión | Limitación |
|---|---|---|
| `openidconnect` | 4.1.0 | Cliente (RP), no proveedor |
| `oauth2` | 5.0.0 | Cliente, no servidor |
| `oxide-auth` | 0.6.1 | Solo OAuth2, último release junio 2024 |
| `openid` | 0.25.0 | Cliente |

No existe una librería de OP madura y mantenida que cubra OIDC + OAuth2 con el nivel de garantía requerido.

## Decisión propuesta

Implementar la superficie del OP en `neoid-oidc` usando:

- **JOSE** para firma, verificación y JWKS (`jsonwebtoken` + `jsonwebkey`, con `josekit` como alternativa evaluada).
- **Tipos y validación** de parámetros OAuth/OIDC propios, guiados por las RFC y OpenID Core.
- **Criptografía de librería**, nunca propia.
- **Arnés de conformidad** con `openidconnect` como RP, cubriendo discovery, PKCE, nonce, códigos, refresh, userinfo, revocación y logout.

La decisión se ratifica en M5 con una prueba de concepto que demuestre el flujo completo y el arnés en verde.

## Alternativas consideradas

| Alternativa | Motivo de no adoptar |
|---|---|
| `oxide-auth` como núcleo | Sin OIDC, sin mantenimiento reciente, modelo de sesión distinto |
| Incrustar un IdP existente (Kanidm, Rauthy) | Aplicaciones completas, no librerías; imponen modelo y despliegue |
| Delegar en un IdP externo | Contradice el requisito de directorio nativo |
| Escribir JOSE propio | Prohibido por riesgo criptográfico |

## Consecuencias

- Mayor esfuerzo en M6 y necesidad de tests de protocolo exhaustivos.
- Control total sobre claims, multi-organización y auditoría.
- Riesgo de desviación del estándar; se mitiga con el arnés y revisión externa antes de 1.0.
- Si la prueba de concepto de M5 falla, se replantea con evidencia y un nuevo ADR.

## Referencias

- [Perfil OIDC](../security/oidc-profile.md)
- Decisión D2 en [decisiones](../decisions.md)
