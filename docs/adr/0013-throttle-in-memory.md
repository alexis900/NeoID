# ADR-0013: Throttle en memoria hasta 1.0

- **Estado:** Sustituido por [ADR-0016](0016-persistent-throttle.md)
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

El throttle de autenticación, MFA y recuperación vive en memoria (`crates/neoid-authn/src/throttle.rs`). El modelo de amenazas acepta un único proceso en 0.x, pero `controls.md` exige contadores en PostgreSQL cuando haya varias instancias. Escalar ahora con el throttle actual multiplicaría los intentos por réplica y perdería los bloqueos en cada reinicio.

## Decisión

Mantener el throttle en memoria durante 0.x, con estas condiciones:

- El despliegue de referencia sigue siendo un único proceso.
- El servidor emite un aviso al arrancar: el throttle no comparte estado.
- No se escala horizontalmente hasta mover los contadores a PostgreSQL.
- El traslado a PostgreSQL es requisito de la puerta de 1.0.

## Consecuencias

- No se añade una tabla ni una migración prematura.
- Un reinicio limpia bloqueos y varias réplicas no comparten cuota; es un riesgo residual aceptado y visible.
- Antes de escalar: contador atómico por `(key, window)`, pruebas con dos instancias y actualización de `controls.md` y del modelo de amenazas.

## Referencias

- [D7](../decisions.md)
- [Controles de seguridad](../security/controls.md)
- [Modelo de amenazas](../security/threat-model.md)
