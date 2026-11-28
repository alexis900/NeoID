# ADR-0015: Cadena de hashes de auditoría en M7

- **Estado:** Implementado en M7 (0.6.0)
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

El modelo de amenazas y AC-07 exigen una auditoría append-only con cadena de hashes verificable. En 0.x `audit_events` solo recibe inserciones y la migración `0018` retira `UPDATE` y `DELETE` al rol `neoid_app`, pero no existe cadena ni comando de verificación. M7 es el hito de auditoría y operación.

## Decisión

Aplazar la cadena de hashes a M7 y mantener en 0.x la inmutabilidad básica:

- `neoid_app` solo puede `INSERT` y `SELECT` sobre `audit_events`.
- El owner de la base puede alterar filas; la cadena es la detección de esa manipulación.
- M7 añade `prev_hash`/`hash`, backfill, comando de verificación y pruebas de manipulación.

## Implementación

- Migración `0021_audit_chain.sql`: añade `prev_hash` y `hash`; un trigger rechaza inserciones sin hash.
- Hash SHA-256 sobre JSON canónico (`version`, `id`, `occurred_at` en UTC, actor, organización, acción, recurso, resultado, `request_id` y `metadata`) más el hash anterior; el primer evento usa un génesis de 32 bytes cero.
- `AuditService` serializa los appends con `pg_advisory_xact_lock` sobre una clave constante y asigna `id`/`occurred_at` antes de calcular el hash.
- `neoid-server migrate` rellena la cadena de filas legacy con el rol de migración, que es el único con `UPDATE`.
- `neoid-server audit verify` recorre la cadena y devuelve código de salida distinto de cero ante manipulación, borrado o reordenación.
- `neoid-server audit backfill` permite repetir el relleno de forma idempotente.

## Consecuencias

- La promesa de detección de manipulación cubre los eventos nuevos y los existentes tras ejecutar `migrate`.
- Antes de 1.0 se exige la cadena verificada y una revisión de la retención.
- `neoid_app` sigue sin `UPDATE`/`DELETE`; el relleno lo ejecuta el rol de migración.

## Referencias

- [Modelo de amenazas](../security/threat-model.md)
- [Criterios de aceptación](../acceptance-criteria.md)
- [Migración 0018](../../migrations/0018_audit_append_only.sql)
