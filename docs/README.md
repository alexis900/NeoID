# Documentación

Punto de entrada a la documentación de NeoID.

| Documento | Para qué |
|---|---|
| [Alcance](scope.md) | Límites del proyecto y exclusiones |
| [Arquitectura](architecture/overview.md) | Principios, runtime y despliegue |
| [Módulos](architecture/modules.md) | Responsabilidades y fronteras |
| [Repositorios](architecture/repositories.md) | Relación con NeoUI |
| [Modelo de datos](architecture/data-model.md) | Esquema e invariantes |
| [NeoDNS](applications/neodns.md) | Integración y permisos por aplicación |
| [NeoUI](architecture/neoui.md) | Interfaz compartida desde cero |
| [Desarrollo local](development.md) | Entorno reproducible, tests y convenciones |
| [Despliegue](deployment.md) | Docker, Compose, secretos y operación |
| [Modelo de amenazas](security/threat-model.md) | Activos y riesgos |
| [Controles](security/controls.md) | Parámetros exigibles |
| [Perfil OIDC](security/oidc-profile.md) | Superficie de protocolo |
| [Roadmap](roadmap.md) | Hitos y puertas |
| [Criterios de aceptación](acceptance-criteria.md) | Definition of Done |
| [Decisiones](decisions.md) | Estado de D1–D16 |
| [Backlog](issues.md) | Issues previstas |
| [ADRs](adr/README.md) | Decisiones con contexto |

## Convención

- La documentación explica **diseño e intención**; no replica el código.
- Un cambio de arquitectura, seguridad o API actualiza el documento correspondiente o añade un ADR.
- Las decisiones abiertas viven en [decisions.md](decisions.md) hasta su ratificación.
