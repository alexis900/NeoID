# ADR-0005: Versionado y release

- **Estado:** Aceptado
- **Fecha:** 2026-11-19
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID es greenfield y se desarrolla por hitos. Se necesita una política predecible para consumidores, despliegues y compatibilidad de datos.

## Decisión

Versionado semántico:

| Cambio | Versión |
|---|---|
| Interno, sin funcionalidad relevante | `0.0.x` |
| Hito funcional | `0.x.0` |
| Primera versión estable | `1.0.0` |

- Fuente única de versión en el workspace Cargo; `web/package.json` sincronizado.
- Tags `vX.Y.Z`.
- CHANGELOG Keep a Changelog actualizado en el mismo PR.
- Ramas cortas por tarea; `main` siempre desplegable.
- Rama de fase opcional (`dev/mN`) cuando un hito necesita integrar varios PRs; se cierra con un PR de vuelta a `main`.
- Releases desde `main` con tag y notas.
- Migraciones forward-only; los cambios destructivos usan expand/contract en releases distintas.

## Consecuencias

- Un consumidor puede fijar un tag y actualizar con expectativas claras.
- `0.x` permite romper APIs con aviso en CHANGELOG.
- 1.0.0 exige compatibilidad de API, migración documentada y criterios de aceptación completos.
- La versión de NeoUI es independiente; NeoID fija el tag que consume.

## Referencias

- [Roadmap](../roadmap.md)
- [Criterios de aceptación](../acceptance-criteria.md)
