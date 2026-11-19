# ADR-0001: Monolito modular

- **Estado:** Aceptado
- **Fecha:** 2026-11-19
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID debe cubrir identidad, organizaciones, autenticación, autorización, OIDC, auditoría y consola. El equipo es pequeño y el despliegue objetivo es Docker/Linux en comunidades. La separación prematura en servicios añadiría red, contratos distribuidos, observabilidad y fallos parciales sin necesidad demostrada.

## Decisión

Un único binario Rust con un workspace de crates por módulo, límites de dependencia declarados y verificados en CI. La comunicación entre módulos es en proceso, mediante APIs públicas de crate.

```text
core ← dominios ← api ← server
```

## Alternativas consideradas

| Alternativa | Motivo de rechazo |
|---|---|
| Microservicios por dominio | Complejidad operativa y transaccional desproporcionada |
| Monolito sin módulos | Degradación rápida de límites y acoplamiento |
| Varios binarios por superficie | Duplica configuración y despliegue sin beneficio actual |

## Consecuencias

- Un solo despliegue, una sola base de datos, transacciones locales.
- Los límites se sostienen con `xtask check-arch` y revisión de PR.
- Una futura extracción es posible porque los módulos no comparten tablas ni estado global.
- El binario crece; se mide y se vigila el tiempo de compilación.

## Referencias

- [Arquitectura](../architecture/overview.md)
- [Módulos](../architecture/modules.md)
