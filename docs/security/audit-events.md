# Eventos de auditoría

Taxonomía de los eventos que escribe `AuditService` en `audit_events`. Es un contrato append-only: los eventos no se actualizan ni se borran. Cualquier acción sensible nueva debe añadir su evento aquí, emitirlo mediante `AuditService` y cubrirlo con un test.

## Convención

- Formato: `<dominio>.<objeto>.<acción>`, en minúsculas y separado por puntos.
- `outcome = allowed`: la acción se completó. La acción usa participio o pasado (`created`, `updated`, `revoked`, `verified`).
- `outcome = denied`: la acción se rechazó. La acción describe el intento (`access.denied`, `auth.login.failed`, `group.member_add`) o el motivo (`oidc.refresh.reused`).
- `actor_identity_id`: identidad que ejecuta la acción, si existe.
- `organization_id`: organización afectada, si la acción es de tenant. Nunca se acepta desde el cuerpo; se deriva del ámbito o de la sesión.
- `resource`: identificador estable del recurso (UUID, slug, `client_id`, nombre de permiso). Nunca contiene secretos, tokens, contraseñas ni PII innecesaria.
- `request_id`: identificador de la petición HTTP cuando exista.
- `metadata`: reservado. No se usa para duplicar columnas ni para introducir payloads.

## Severidad

La severidad es una propiedad de la taxonomía, no una columna de `audit_events`. Se usa para alertas, filtros y exportación (M7 #126) y para decidir retención.

| Severidad | Uso |
|---|---|
| `critical` | Cambios de administración de plataforma, concesión de administrador, rotación de claves, manipulación de auditoría. |
| `high` | Autenticación, sesiones, MFA, recuperación, invitaciones, aplicaciones/clientes, consentimiento y emisión de tokens. |
| `medium` | Roles, grupos, permisos y cambios de configuración de organización. |
| `low` | Lecturas administrativas y eventos informativos. |

## Catálogo

### Identidad y autenticación

| Acción | Resultado | Actor | Organización | Recurso | Severidad |
|---|---|---|---|---|---|
| `auth.login.succeeded` | allowed | identidad | — | identidad | high |
| `auth.login.failed` | denied | identidad (si existe) | — | cuenta/intento | high |
| `auth.mfa.verified` | allowed | identidad | — | factor | high |
| `auth.mfa.failed` | denied | identidad (si existe) | organización | tenant/login/step-up | high |
| `session.expired` | allowed | identidad | — | idle/absolute | medium |
| `auth.mfa.enrolled` | allowed | identidad | — | factor | high |
| `auth.mfa.enrollment_required` | allowed | identidad | — | política de organización | medium |
| `auth.mfa.disabled` | allowed | identidad | — | factor | high |
| `auth.mfa.recovery_codes.regenerated` | allowed | identidad | — | factor; metadata `count` | high |
| `auth.webauthn.enrolled` | allowed | identidad | — | passkey | high |
| `auth.webauthn.updated` | allowed | identidad | — | passkey | high |
| `auth.webauthn.removed` | allowed | identidad | — | passkey; metadata `remaining` | high |
| `auth.webauthn.verified` | allowed | identidad | — | passkey o `step_up` | high |
| `auth.webauthn.failed` | denied | identidad (si existe) | — | login/step-up | high |
| `auth.password.changed` | allowed | identidad | — | identidad | high |
| `auth.password.reauth.failed` | denied | identidad | — | `mfa` | medium |
| `auth.recovery.requested` | allowed | — | — | cuenta | high |
| `auth.recovery.completed` | allowed | identidad | — | identidad | high |
| `session.created` | allowed | identidad | organización | sesión | high |
| `session.revoked` | allowed | identidad | organización | sesión o `all` | high |
| `identity.email.verified` | allowed | identidad | — | email | medium |
| `identity.avatar.updated` | allowed | identidad | — | identidad | medium |
| `identity.avatar.removed` | allowed | identidad | — | identidad | medium |
| `tenant.resolve` | denied | identidad | organización | organización | low |
| `tenant.switch` | denied | identidad | organización | organización | medium |
| `tenant.switched` | allowed | identidad | organización destino | organización | medium |
| `access.denied` | denied | identidad | organización | permiso | high |

### Organizaciones, miembros e invitaciones

| Acción | Resultado | Actor | Organización | Recurso | Severidad |
|---|---|---|---|---|---|
| `org.member.invited` | allowed | identidad | organización | email/invitación | high |
| `org.invitation.revoked` | allowed | identidad | organización | invitación | high |
| `org.invitation.accepted` | allowed | identidad | organización | invitación | high |

### Roles y grupos

| Acción | Resultado | Actor | Organización | Recurso | Severidad |
|---|---|---|---|---|---|
| `role.created` | allowed | identidad | organización | rol | medium |
| `role.updated` | allowed | identidad | organización | rol | medium |
| `role.deleted` | allowed | identidad | organización | rol | high |
| `role.assigned` | allowed | identidad | organización | membresía/rol | medium |
| `role.unassigned` | allowed | identidad | organización | membresía/rol | medium |
| `group.created` | allowed | identidad | organización | grupo | medium |
| `group.updated` | allowed | identidad | organización | grupo | medium |
| `group.deleted` | allowed | identidad | organización | grupo | high |
| `group.member_added` | allowed | identidad | organización | grupo | medium |
| `group.member_removed` | allowed | identidad | organización | grupo | medium |
| `group.member_add` | denied | identidad | organización | grupo | high |
| `group.role_assigned` | allowed | identidad | organización | grupo | medium |
| `group.role_unassigned` | allowed | identidad | organización | grupo | medium |

### Aplicaciones y OIDC/OAuth

| Acción | Resultado | Actor | Organización | Recurso | Severidad |
|---|---|---|---|---|---|
| `application.created` | allowed | identidad | organización | slug | high |
| `application.updated` | allowed | identidad | organización | aplicación | high |
| `oauth.client.created` | allowed | identidad | organización | `client_id` | high |
| `oidc.consent.granted` | allowed | identidad | organización | authorization request | high |
| `oidc.consent.denied` | denied | identidad | organización | authorization request | high |
| `oidc.code.issued` | allowed | identidad | organización | authorization request | high |
| `oidc.tokens.issued` | allowed | identidad | organización | `client_id` | high |
| `oidc.refresh.reused` | denied | identidad | organización | familia de refresh | critical |
| `oidc.access_token.revoked` | allowed | identidad | organización | `jti` | high |
| `oidc.refresh.revoked` | allowed | identidad | organización | familia de refresh | high |
| `oidc.logout` | allowed | identidad | organización | sesión | high |
| `oidc.keys.rotated` | allowed | — | — | claves de firma | critical |
| `crypto.master_key.rotation.started` | allowed | — | — | master key | critical |
| `crypto.master_key.rotation.completed` | allowed | — | — | master key | critical |
| `crypto.master_key.rotation.failed` | allowed | — | — | master key | critical |
| `crypto.master_key.verification.completed` | allowed | — | — | master key | high |
| `crypto.master_key.verification.failed` | allowed | — | — | master key | high |
| `audit.exported` | allowed | identidad | organización/— | formato | medium |

### Administración de plataforma

| Acción | Resultado | Actor | Organización | Recurso | Severidad |
|---|---|---|---|---|---|
| `admin.user.create` | allowed | admin | — | identidad | critical |
| `admin.user.grant` | allowed | admin | — | identidad | critical |
| `admin.user.revoke` | allowed | admin | — | identidad | critical |
| `admin.user.status` | allowed | admin | — | identidad | high |
| `admin.user.update` | allowed | admin | — | identidad | high |
| `admin.user.delete` | allowed | admin | — | identidad | critical |
| `admin.membership.move` | allowed | admin | origen/destino | identidad | critical |
| `admin.user.mfa.reset` | allowed | admin / cli | — | id de usuario; metadata `user_id`, `mfa_was_enabled`, `revoked_sessions`; en CLI `operator=cli`, `operator_identity_id=null`, `host`, `environment`, `reason`, `operation_id`, `result` | critical |
| `admin.email.update` | allowed | admin | — | configuración SMTP | high |

### Correo interno

| Acción | Resultado | Actor | Organización | Recurso | Severidad |
|---|---|---|---|---|---|
| `email.gateway.sent` | allowed | servicio interno | — | plantilla | medium |

## Reglas de emisión

1. **Nunca cambia la decisión.** Si escribir la auditoría falla, se registra el error y la operación sigue; salvo que la propia operación requiera atomicidad explícita.
2. **Sin secretos.** No se guardan contraseñas, tokens, códigos, claves, cookies, secretos de cliente ni cuerpos completos.
3. **Sin PII innecesaria.** El email solo aparece cuando es el recurso de la acción (invitación, verificación).
4. **Un evento por efecto.** Una operación que crea varios recursos puede emitir varios eventos si cada efecto es auditable por separado.
5. **Denegaciones incluidas.** Un acceso denegado, un login fallido, un refresh reutilizado o un consentimiento rechazado son eventos, no logs.
6. **Correlación.** `request_id` conecta auditoría, logs y trazas.
7. **Append-only.** Ningún módulo actualiza o borra `audit_events`. Cada evento se encadena por SHA-256 y se verifica con `neoid-server audit verify`.
8. **Referencias históricas.** `actor_identity_id` y `organization_id` no tienen FK mutable: borrar la entidad no reescribe el evento ni rompe la cadena.
9. **Atomicidad explícita.** Las operaciones que lo exigen, como el reset administrativo de MFA, escriben el evento en la misma transacción que el cambio de dominio.

## Huecos conocidos

- Rotación de secretos de cliente y deshabilitación de aplicaciones: pendientes de implementación; añadir sus eventos cuando exista la operación.
- La rotación de material de firma emite `oidc.keys.rotated`; la rotación de la
  master key emite `crypto.master_key.rotation.*` y la verificación
  `crypto.master_key.verification.*`, con versiones y conteos en `metadata` pero
  sin material de clave.
- La cadena de integridad se implementó en #125 y la consulta/exportación en #126.
- La revisión de #129 valida que la cobertura siga siendo completa.
