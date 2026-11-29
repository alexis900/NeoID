# Revisión de seguridad M7 — noviembre 2026

- **Alcance:** cierre de los hallazgos de la auditoría integral 2026-11 tratados en las
  PR #167 a #188.
- **Método:** revisión estática, tests unitarios/integración contra PostgreSQL 17,
  revisión adversarial del diff y CI.
- **Estado:** sin bypass remoto conocido de la política de administradores.

## Controles verificados

- MFA obligatorio para `platform_admins` y roles `platform.*`; la puerta se aplica a
  sesión, tenant, guard, OIDC (authorize, canje, refresh, UserInfo), step-up y cambio de
  organización.
- Revocación efectiva de administradores, retirada de roles de plataforma, protección del
  último administrador y bootstrap de siembra única.
- Login, reautenticación, MFA/step-up y solicitudes de reset con admisión atómica y
  advisory locks de cuenta/IP; límites compartidos por instancia.
- Cambio de contraseña, reset e inscripción MFA con bloqueo de identidad; el token de
  sesión rota al confirmar la inscripción.
- OIDC con consentimiento atómico, refresh reclamado de forma condicional, `auth_time`
  real, `max_age`/`prompt`, idle de sesión y auditoría fail-closed en emisión.
- Invitaciones con cuota atómica, sin reactivación de `suspended`/`removed`, y rol por
  defecto validado por FK/trigger.
- Superficie HTTP con cabeceras de seguridad, cuerpo limitado y rate limit compartido en
  OAuth.
- Cripto: versionado por fila, reencifrado/verificación, arranque que descifra muestras y
  rechazo de formato legacy salvo ventana explícita.
- Backups cifrados con checksum del artefacto final y restore verificado.

## Riesgos residuales

- Contraseña/email comprometidos: MFA no protege si el atacante ya controla ambos.
- Access tokens JWT validables offline hasta `exp`; UserInfo sí comprueba sesión.
- Robo de refresh token: detección probabilística, con gracia de 2 s para reintentos.
- Throttle en NAT/IP compartida y DoS del contador global.
- Break-glass no rota la contraseña.
- Deadlock estructural posible al degradar administradores mutuamente por el orden de
  locks de auditoría; PostgreSQL aborta una operación.
- Ocupación de pool durante Argon2 bajo bloqueo de identidad.
- No se ha ejecutado pentest, fuzzing ni pruebas de carga.

## Evidencia

- `docs/audits/pr-167-remediation.md`.
- `docs/security/controls.md`, `docs/security/threat-model.md`,
  `docs/security/oidc-profile.md`, `docs/security/audit-events.md`.
- Tests de concurrencia, auditoría y rotación en `crates/*/tests` y `web/test`.
