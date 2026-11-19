# ADR-0002: Multi-organización con esquema compartido

- **Estado:** Aceptado
- **Fecha:** 2026-11-19
- **Decisores:** Responsable técnico de NeoID

## Contexto

Una identidad puede pertenecer a varias organizaciones sin duplicar su cuenta. El aislamiento entre organizaciones es un requisito fundamental y un fallo aquí invalida el producto. El despliegue es de una sola instancia con PostgreSQL.

## Decisión

Una base de datos y un esquema compartido. Todas las tablas de tenant llevan `organization_id` no nulo. El acceso se realiza exclusivamente a través de un `TenantScope` derivado de la sesión y la ruta, nunca del cuerpo de la petición.

Se refuerza con:

- Claves compuestas `UNIQUE (organization_id, id)` y FKs compuestas en tablas hijas.
- Funciones de consulta que exigen `TenantScope`.
- Tests cross-tenant por recurso, con respuesta 404 uniforme.
- Auditoría de toda denegación.

Row-Level Security se evaluará como endurecimiento antes de 1.0, no como sustituto del control de aplicación.

## Alternativas consideradas

| Alternativa | Motivo de rechazo |
|---|---|
| Base de datos por organización | Operación y migraciones multiplicadas; inviable para comunidades |
| Esquema por organización | Complejidad de conexión y migración; poco valor frente a esquema compartido |
| RLS desde el inicio | Requiere fijar el tenant por transacción y complica el pool; se pospone con condiciones claras |

## Consecuencias

- El aislamiento depende de disciplina de código y tests; por eso son obligatorios.
- Las consultas nuevas sin test cross-tenant no se aceptan.
- RLS queda como puerta de 1.0 si el coste es asumible.
- Los backups y la exportación son por base, con filtrado lógico.

## Referencias

- [Modelo de datos](../architecture/data-model.md)
- [Controles](../security/controls.md)
- Decisión D4 en [decisiones](../decisions.md)
