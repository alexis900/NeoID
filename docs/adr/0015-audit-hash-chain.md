# ADR-0015: Cadena de hashes de auditoría en M7

- **Estado:** Aceptado — aplazado a M7
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

El modelo de amenazas y AC-07 exigen una auditoría append-only con cadena de hashes verificable. En 0.x `audit_events` solo recibe inserciones y la migración `0018` retira `UPDATE` y `DELETE` al rol `neoid_app`, pero no existe cadena ni comando de verificación. M7 es el hito de auditoría y operación.

## Decisión

Aplazar la cadena de hashes a M7 y mantener en 0.x la inmutabilidad básica:

- `neoid_app` solo puede `INSERT` y `SELECT` sobre `audit_events`.
- El owner de la base puede alterar filas; la cadena es la detección de esa manipulación.
- M7 añade `prev_hash`/`hash`, backfill, comando de verificación y pruebas de manipulación.

## Consecuencias

- La promesa de detección de manipulación no está completa hasta M7; queda registrada como riesgo residual.
- Antes de 1.0 se exige la cadena verificada y una revisión de la retención.
- La migración de M7 debe ser forward-only y preservar los eventos existentes.

## Referencias

- [Modelo de amenazas](../security/threat-model.md)
- [Criterios de aceptación](../acceptance-criteria.md)
- [Migración 0018](../../migrations/0018_audit_append_only.sql)
