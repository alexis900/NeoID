# Política de seguridad

## Versiones soportadas

NeoID está en 0.x y aún no es 1.0. Las correcciones de seguridad se aplican en `main` y en el último tag publicado. No se mantienen ramas antiguas.

## Reportar una vulnerabilidad

**No abras una issue pública.** Usa la pestaña **Security → Report a vulnerability** del repositorio:

<https://github.com/alexis900/NeoID/security/advisories/new>

Incluye:

- Versión o commit afectado.
- Pasos de reproducción mínimos.
- Impacto esperado y activos afectados.
- Cualquier mitigación o parche sugerido.

Acusaremos recibo en un plazo orientativo de 72 horas y coordinaremos la divulgación después de publicar la corrección. No divulgues el problema hasta que exista un parche o una fecha acordada.

## Alcance

Entran en el alcance:

- Autenticación, sesiones, MFA y recuperación.
- Autorización, roles, grupos y aislamiento entre organizaciones.
- OIDC/OAuth 2.0 y manejo de tokens.
- Correo saliente, invitaciones y enlaces con token.
- Configuración, secretos y despliegue de referencia.

Quedan fuera, salvo que demuestren un impacto real: fuerza bruta volumétrica, ingeniería social, denegación de servicio por saturación de red y vulnerabilidades en dependencias sin explotación en NeoID.

## Buenas prácticas para investigadores

- Usa una cuenta y una organización de prueba.
- No accedas a datos de terceros ni modifiques sistemas que no controles.
- No publiques tokens, cookies ni datos personales en el reporte.
- Si el fallo afecta a NeoUI, repórtalo también en <https://github.com/alexis900/NeoUI/security/advisories/new>.

## Referencias

- [Controles de seguridad](docs/security/controls.md)
- [Modelo de amenazas](docs/security/threat-model.md)
- [Perfil OIDC](docs/security/oidc-profile.md)
