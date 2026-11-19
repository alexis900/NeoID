# ADR-0003: Frontera con NeoUI

- **Estado:** Aceptado
- **Fecha:** 2026-11-19
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID debe usar NeoUI como biblioteca de interfaz compartida. NeoUI se reconstruye desde cero. Existe el riesgo de que NeoID duplique componentes o de que NeoUI absorba lógica de negocio para resolver una pantalla concreta.

## Decisión

NeoUI es un repositorio independiente con dos paquetes: `@neoui/tokens` y `@neoui/react`. NeoID lo consume como submódulo fijado a un tag y compila desde fuente.

NeoUI contiene exclusivamente tokens, componentes genéricos y comportamiento de accesibilidad. No contiene rutas, clientes de API, autenticación, autorización, persistencia, estado de negocio ni textos traducidos.

NeoID no declara primitivas propias de interfaz. Los compuestos de negocio viven en `web/src/features` y componen NeoUI.

## Alternativas consideradas

| Alternativa | Motivo de rechazo |
|---|---|
| Copiar componentes en NeoID | Duplicación y divergencia visual |
| Incluir NeoUI como workspace del monorepo | Acopla releases de varias aplicaciones |
| Publicar en registro privado | Añade infraestructura sin necesidad actual |

## Consecuencias

- Actualizar NeoUI es un PR propio con pruebas visuales.
- Un componente nuevo nace de una necesidad real de NeoID, no de especulación.
- La separación es reversible: las rutas de importación no cambian si se consolida.
- La revisión de PR debe rechazar primitivas locales.

## Referencias

- [NeoUI](../architecture/neoui.md)
- [Repositorios](../architecture/repositories.md)
