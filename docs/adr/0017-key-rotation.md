# ADR-0017: Rotación de claves de firma y master key

- **Estado:** Aceptado
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

`signing_keys` guarda la clave RS256 actual, cifrada con la master key. El JWKS publica una sola clave y el servidor solo verifica con la actual. M7 exige rotar claves y master key sin downtime y sin invalidar tokens vigentes.

## Decisión

### Claves de firma

- Estados `current`, `next` y `retired`.
- `neoid-server keys rotate`:
  1. retira la `current`,
  2. promueve la `next` si existe o crea una nueva `current`,
  3. crea una nueva `next`.
- El JWKS publica `current`, `next` y las retiradas durante **1 día**, ventana muy superior a la vida de 10 minutos de los tokens.
- Los tokens nuevos se firman con `current`; los anteriores se verifican por `kid` con cualquier clave publicada.
- El servidor recarga el conjunto como máximo cada 5 segundos, sin reinicio.

### Master key

- `neoid-server keys reencrypt` descifra todas las claves con la master key actual y las vuelve a cifrar con `NEOID_MASTER_KEY_NEW_FILE` o `NEOID_MASTER_KEY_NEW`.
- La operación es transaccional: si una clave no descifra o no cifra, no se escribe ninguna.
- La master key antigua deja de servir inmediatamente para recargar claves; las instancias en marcha mantienen su copia en memoria hasta el reinicio.
- Secuencia recomendada: rotar claves de firma con la master key compartida, reencryptar la master key y hacer rolling restart con la nueva.

## Consecuencias

- La rotación no invalida access tokens ni ID tokens vigentes.
- Las claves retiradas se conservan al menos 1 día; la limpieza de claves antiguas queda para la revisión de retención.
- Cambiar la master key requiere coordinación de despliegue; no se acepta una rotación que deje instancias sin poder descifrar claves nuevas.
- Cada rotación emite `oidc.keys.rotated` o `oidc.master_key.rotated`.

## Referencias

- [Perfil OIDC](../security/oidc-profile.md)
- [Eventos de auditoría](../security/audit-events.md)
- [ADR-0011](0011-oidc-poc-and-d2-d3.md)
