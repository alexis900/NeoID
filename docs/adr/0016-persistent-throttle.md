# ADR-0016: Throttle persistente en PostgreSQL

- **Estado:** Aceptado — sustituye a ADR-0013
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

ADR-0013 aceptó un throttle en memoria porque el despliegue de 0.x era un único proceso. La issue #102 exige que dos instancias compartan el estado y que los bloqueos sobrevivan a un reinicio. El throttle en memoria no cumple ninguna de las dos cosas.

## Decisión

Persistir los contadores en PostgreSQL:

- Tabla `throttle_entries` con `key` (SHA-256 de ámbito, cuenta o IP), `window_start`, `failures` y `locked_until`.
- `DbThrottle` hace un upsert atómico con `ON CONFLICT` y un `UPDATE` del plazo dentro de la misma transacción, por cuenta e IP.
- `AuthnService` y `MfaService` usan `DbThrottle`; el `Throttle` en memoria queda solo para pruebas unitarias.
- `cleanup` elimina entradas con más de un día sin actividad.
- No se introduce Redis.

## Consecuencias

- Dos instancias comparten el mismo bloqueo y un reinicio no lo borra.
- La clave es un hash: la tabla no almacena correos ni IPs en claro.
- Si PostgreSQL no está disponible, el throttle falla cerrado (la autenticación devuelve error), igual que el resto de la autenticación.
- Los tests de integración cubren dos instancias y un reinicio simulado.

## Referencias

- [ADR-0013](0013-throttle-in-memory.md) — sustituido
- [Controles de seguridad](../security/controls.md)
- [Migración 0019](../../migrations/0019_throttle.sql)
