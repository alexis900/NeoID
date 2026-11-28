# ADR-0012: Licencia Apache-2.0

- **Estado:** Aceptado
- **Fecha:** 2026-11-28
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID es un proveedor de identidad y acceso que se distribuye como backend, consola y despliegue. La decisión D13 seguía abierta y el repositorio no tenía licencia. Se necesita una licencia permisiva, compatible con uso comercial y con la política de dependencias, que no imponga copyleft a las aplicaciones que se integran por OIDC.

## Decisión

Adoptar Apache License 2.0 para todo el código original del repositorio.

- `LICENSE` en la raíz.
- `license = "Apache-2.0"` en `[workspace.package]` y `license.workspace = true` en cada crate.
- `license` en `web/package.json`.
- Las dependencias conservan sus licencias; `deny.toml` sigue validando compatibilidad.
- Las distribuciones incluyen `LICENSE`: imagen Docker (`/licenses/LICENSE`) y bundle web (`/app/LICENSE`).

No se adopta `MIT OR Apache-2.0` para el repositorio completo. Se valorará por crate si alguna librería se publica de forma independiente.

## Alternativas

| Licencia | Motivo para descartarla |
|---|---|
| MIT | Sin concesión explícita de patentes ni cláusula de marca; menos adecuada para infraestructura de seguridad. |
| AGPL-3.0 | Copyleft de red; muchas empresas la prohíben y exigiría CLA desde el primer commit para un modelo comercial. |
| MPL-2.0 | Copyleft por fichero; complejidad innecesaria para este proyecto. |
| BSL / Elastic | No es open source; daña la confianza y la auditabilidad. |

## Consecuencias

- Uso comercial, self-hosting y derivados cerrados permitidos; no hay obligación de publicar modificaciones.
- Concesión de patentes y represalia por litigio; la marca no se concede.
- Compatible con GPLv3; no con GPLv2.
- Las contribuciones se presumen bajo Apache-2.0 (§5). Un cambio futuro a dual licensing comercial exigiría CLA; no se adopta ahora.
- NeoUI es un repositorio separado y también se distribuye bajo Apache-2.0 desde la versión 0.1.7. El submódulo de NeoID apunta a ese tag; la licencia de NeoID no se extiende al submódulo, pero ambas son compatibles.
- La imagen Docker y el bundle web deben incluir una copia de `LICENSE`.

## Referencias

- [LICENSE](../../LICENSE)
- [D13](../decisions.md)
- [Repositorios](../architecture/repositories.md)
