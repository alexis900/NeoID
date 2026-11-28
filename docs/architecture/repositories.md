# Repositorios

NeoID y NeoUI viven en repositorios separados. La separación es deliberada y reversible.

| Repositorio | Contenido | Consumidor |
|---|---|---|
| `alexis900/NeoID` | Backend, API, consola, despliegue y documentación | Operadores de NeoID |
| `alexis900/NeoUI` | Tokens y componentes React compartidos | NeoID y futuras aplicaciones Neo |

## Por qué separados

- NeoUI tiene su propio ciclo de release y lo consumen varias aplicaciones.
- NeoID no debe poder modificar la librería de interfaz para resolver un caso local.
- Los permisos y la CI son distintos: NeoUI se valida con tests de componentes; NeoID con tests de dominio, integración y protocolo.

## Cómo consume NeoID a NeoUI

NeoUI se añade como submódulo fijado a un tag revisado:

```bash
git submodule add https://github.com/alexis900/NeoUI.git web/vendor/neoui
```

- El submódulo apunta a un **tag**, no a una rama móvil.
- La compilación de NeoUI forma parte del build del frontend (`tsc -b`).
- Actualizar NeoUI es un PR propio con su CHANGELOG y pruebas visuales.
- Para desarrollo local se documentará `pnpm link`; nunca se edita el código de `web/vendor/neoui` en el repo de NeoID.

## Frontera

NeoUI **no** contiene rutas, clientes de API, autenticación, autorización, persistencia, estado de negocio ni textos traducidos. NeoID **no** contiene primitivas propias de interfaz.

## Reversibilidad

Si en el futuro se decide consolidar en un monorepo:

1. Las rutas de importación (`@neoui/react`) no cambian.
2. El submódulo se sustituye por un workspace de pnpm.
3. El historial de NeoUI se preserva mediante `git subtree` o fusión con historia.

Nada en el diseño actual impide esa consolidación. La decisión de mantener repos separados es de operación, no estructural.

## Licencia

NeoID se distribuye bajo Apache-2.0. NeoUI también se distribuye bajo Apache-2.0 desde la versión 0.1.7; la licencia de NeoID no se extiende al submódulo, pero ambas son compatibles. Ver [ADR-0012](../adr/0012-apache-2.0-license.md).
