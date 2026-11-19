# Criterios de aceptación

## Definition of Done

Una issue se considera terminada solo si:

- [ ] Cumple todos sus criterios de aceptación.
- [ ] Incluye tests automatizados del comportamiento y de los casos negativos.
- [ ] Incluye test cross-tenant si toca datos de organización.
- [ ] Incluye migración y test desde base vacía si cambia el esquema.
- [ ] Emite auditoría si la acción es sensible.
- [ ] Actualiza OpenAPI si cambia la API.
- [ ] Actualiza documentación o añade ADR.
- [ ] No introduce secretos, tokens ni PII en código o logs.
- [ ] Actualiza CHANGELOG.
- [ ] CI verde y criterios marcados en la issue.

## Criterios globales

| ID | Criterio | Verificación |
|---|---|---|
| AC-01 | Aislamiento entre organizaciones | Matriz de peticiones cross-tenant: 404 uniforme, sin filtración, evento `denied` |
| AC-02 | Ciclo de sesión | Tests de login, logout, expiración idle/absoluta y revocación |
| AC-03 | Fuerza bruta y enumeración | Umbral de bloqueo; comparación de tiempos y mensajes |
| AC-04 | MFA | Enrollment, verificación, replay rechazado, recovery de un solo uso |
| AC-05 | OIDC | Arnés con `openidconnect`: discovery, PKCE, nonce, código, refresh, revocación, logout |
| AC-06 | Autorización | Matriz rol × permiso; no amplificación; último owner |
| AC-07 | Auditoría | Cobertura de acciones; append-only; cadena verificada |
| AC-08 | Operación | Compose desde host limpio; migraciones; backup/restore; rotación sin downtime |
| AC-09 | Interfaz | axe sin críticos/serios; teclado; claro/oscuro; responsive; sin duplicar NeoUI |
| AC-10 | Calidad | CI verde; cobertura ≥85% en `oidc`, `authn`, `authz`; ≥70% global |
| AC-11 | Documentación | ADRs, modelo, threat model, runbook, OpenAPI y despliegue actualizados |
| AC-12 | Versionado | Semver aplicado; CHANGELOG y tags coherentes |

## Casos de seguridad obligatorios

| Caso | Resultado esperado |
|---|---|
| Acceso a recurso de otra organización | 404, sin distinción, auditoría `denied` |
| Asignación de rol de otra organización | Rechazo y auditoría |
| Concesión de permiso no poseído | Rechazo |
| Eliminación del último owner | Rechazo |
| Login de usuario inexistente | Mismo mensaje y tiempo que uno existente |
| Código de autorización reutilizado | Rechazo; revocación de tokens derivados |
| Refresh token reutilizado | Revocación de familia y sesión |
| `code_verifier` incorrecto | Rechazo |
| `nonce` incorrecto | Rechazo |
| Redirect URI no registrada | Página local, sin redirección |
| Cliente público sin PKCE | Rechazo |
| TOTP reutilizado | Rechazo |
| Recovery code reutilizado | Rechazo |
| Sesión revocada | 401 en la siguiente petición |
| Petición de mutación sin CSRF | Rechazo |
| Token en log o URL | Test de redacción y revisión |

## Cobertura

- `neoid-oidc`, `neoid-authn`, `neoid-authz`: ≥85%.
- Resto de crates de dominio: ≥75%.
- Global: ≥70%.
- La cobertura no sustituye casos negativos ni pruebas de protocolo.

## Rendimiento de referencia

Objetivos orientativos, medidos en hardware documentado y no bloqueantes hasta M9:

| Operación | Objetivo |
|---|---|
| Login completo (sin MFA) | p95 < 250 ms |
| Verify TOTP | p95 < 50 ms |
| Token endpoint | p95 < 150 ms |
| UserInfo | p95 < 50 ms |
| Listado paginado de miembros | p95 < 200 ms |

Argon2id se calibra para 50–100 ms; el objetivo de login lo incluye.

## Release 1.0.0

- AC-01..AC-12 completos.
- Sin vulnerabilidades críticas ni altas abiertas.
- Backup/restore y rotación de claves ejecutados en ensayo.
- Migración desde la versión anterior documentada y probada.
- Runbook y guía de despliegue revisados.
- CHANGELOG y notas de release publicados.
