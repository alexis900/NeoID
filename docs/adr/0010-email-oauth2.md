# ADR-0010: OAuth2 para el correo saliente

- **Estado:** Aceptado — implementado en Unreleased
- **Fecha:** 2026-11-27
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID envía correo transaccional (verificación, recuperación de cuenta e invitaciones) por SMTP con `AUTH PLAIN`/`LOGIN` y una contraseña guardada cifrada en `email_settings`.

Outlook.com y Hotmail retiraron la autenticación básica por SMTP en septiembre de 2024 y exigen OAuth2 con `XOAUTH2`. Exchange Online desactivará la autenticación básica de SMTP AUTH por defecto a finales de 2026 y los tenants nuevos ya no la admiten. El cliente SMTP actual (`lettre`) solo se configuraba con usuario y contraseña, así que un operador con Microsoft no podía enviar correo sin un relay intermedio.

Las contraseñas de aplicación de Gmail siguen funcionando, pero no son una solución para Microsoft y atan el despliegue a un proveedor concreto.

## Decisión

1. **`XOAUTH2` como segundo método.** `email_settings.auth` vale `password` u `oauth2`. El modo por defecto sigue siendo `password` y el comportamiento existente no cambia. Con `oauth2`, el servidor envía `AUTH XOAUTH2` con el buzón como usuario y un access token como credencial.

2. **El refresh token vive en la base de datos, cifrado.** Se guarda en `email_settings.oauth2_refresh_ciphertext`/`oauth2_refresh_nonce` con AES-256-GCM y una clave derivada de `NEOID_MASTER_KEY`, igual que la contraseña SMTP. Nunca se escribe en configuración, logs ni respuestas de la API. Si el proveedor rota el refresh token, se persiste el nuevo.

3. **El access token solo existe en memoria.** Se cachea en el proceso y se renueva 60 segundos antes de caducar. No se guarda ni se expone.

4. **Flujo de dispositivo, no de redirección.** El refresh token se obtiene una vez con el *device authorization grant* desde el comando `neoid-server email-oauth2`. El operador abre la URL que imprime el comando, introduce el código y espera. No añade endpoints de callback ni superficie web nueva; una interfaz en la consola queda para otro ADR.

5. **Configuración estática del cliente OAuth2.** `[email.oauth2]` contiene `client_id`, `tenant` (por defecto `consumers`), `client_secret` (opcional para cliente público) y `scope`, con overrides `NEOID_EMAIL_OAUTH2_*` y soporte `_FILE`. Son datos de despliegue, no editables desde la consola.

6. **Scope mínimo.** Por defecto `https://outlook.office.com/SMTP.Send offline_access`: solo enviar correo y obtener refresh token. No se piden permisos de lectura de buzón ni de Microsoft Graph.

7. **Desconexión explícita.** `DELETE /v1/admin/email/oauth2` borra el refresh token y devuelve el método a `password`; guardar `auth = password` hace lo mismo. Ambas acciones se auditan.

8. **Dependencia acotada.** Se usa `ureq` con rustls para las peticiones al endpoint de tokens. Es bloqueante, ligera y no introduce un runtime asíncrono anidado; el envío ya se ejecuta en un contexto bloqueante.

## Alternativas descartadas

- **Contraseñas de aplicación de Outlook:** Microsoft ya no las admite en cuentas personales; solo OAuth2.
- **Relay SMTP propio con allowlist de IP:** el despliegue doméstico no tiene IP fija ni reputación, y aumenta la superficie operativa.
- **Flujo de código de autorización con callback:** exige registrar una redirect URI y mantener estado OAuth en el servidor; el flujo de dispositivo cubre el caso de una instalación de un solo host con menos código.
- **Mailer por API HTTP (Resend, Brevo):** resuelve el envío pero no el requisito de Microsoft y añade otro proveedor y otro modelo de secretos.
- **Tokens en configuración (`NEOID_EMAIL_OAUTH2_REFRESH_TOKEN`):** obliga a reiniciar para rotar y expone el token en `docker inspect`/systemd; se descarta.

## Consecuencias

- Un operador con Microsoft necesita registrar una aplicación en Entra ID, habilitar el flujo de cliente público y conceder `SMTP.Send`; está documentado en `docs/deployment.md`.
- El refresh token está cifrado con la `master_key`. El runbook de rotación de [ADR-0018](0018-master-key-versioning.md) lo recifra con la generación nueva, así que no hay que repetir `email-oauth2`; solo si se restaura un backup de una generación cuya clave ya no se posee.
- El envío depende de `login.microsoftonline.com`; un fallo del endpoint devuelve error y no cae a contraseña, para no degradar la seguridad en silencio.
- La consola no muestra el código de dispositivo ni permite elegir el método todavía: el flujo es de operador, el comando deja `auth = oauth2` y guardar desde la pantalla de correo conserva el método. La pantalla completa (selector, estado del token y desconexión) llega en M8.
- Google OAuth2 (mismo `XOAUTH2`) necesita otra autoridad y otro scope; se evaluará en un ADR posterior si se pide.
