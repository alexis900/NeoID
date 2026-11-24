# ADR-0008: `TenantScope` vive con las membresías

- **Estado:** Aceptado
- **Fecha:** 2026-11-24
- **Decisores:** Responsable técnico de NeoID
- **Sustituye parcialmente:** ADR-0002 en la ubicación del tipo, no en el modelo

## Contexto

El aislamiento multi-organización exige que `TenantScope` no pueda fabricarse desde datos del cliente. Rust no permite constructores privados entre crates: si el tipo vive en `core` y expone `pub fn new`, cualquier módulo puede crearlo; si no lo expone, solo `core` podría construirlo, pero `core` no puede consultar membresías sin depender de `sqlx` y de otro dominio.

## Decisión

`TenantScope` vive en `neoid-organizations`, el módulo dueño de las membresías:

- Campo privado y constructor `pub(crate)`.
- Solo `MembershipService::resolve_tenant` lo crea, después de comprobar una membresía `active`.
- El extractor de `neoid-api` obtiene la identidad de la extensión de autenticación y la organización de la ruta; nunca del cuerpo.
- Toda denegación escribe `audit_events` con identidad, organización, acción y request ID.

## Alternativas consideradas

| Alternativa | Motivo de rechazo |
|---|---|
| `core` con constructor público | Cualquier módulo podría falsificar el ámbito |
| `core` consultando membresías | Rompe la frontera: `core` no depende de `sqlx` ni de dominios |
| Crate `tenancy` separado | Duplicaría el dueño de la tabla y la lógica de membresía |

## Consecuencias

- `api` depende de `organizations` para el tipo, lo cual ya era cierto por el dominio.
- `docs/architecture/modules.md` y el resumen se actualizan.
- Los permisos efectivos se añadirán al tipo cuando exista `authz` (M5) sin cambiar su construcción.

## Referencias

- [ADR-0002](0002-multi-tenancy.md)
- [Módulos](../architecture/modules.md)
- [Modelo de datos](../architecture/data-model.md)
