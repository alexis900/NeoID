# ADR-0019 — Passkeys WebAuthn como segundo factor

- **Estado:** Aceptado
- **Fecha:** 2026-12-06
- **Ámbito:** `neoid-authn`, `neoid-identity`, `neoid-api`, consola web

## Contexto

NeoID ya admite contraseña y TOTP con códigos de recuperación. Se quiere
permitir la biometría o el desbloqueo del dispositivo mediante passkeys, tanto
en la consola como en el login OIDC que NeoList abre en un Custom Tab.

El issuer desplegado es `https://10.0.1.10`. WebAuthn no admite una IP como
`RP ID`, de modo que la función no puede activarse hasta publicar la consola en
un nombre DNS con TLS válido (`10-0-1-10.sslip.io` en el entorno previsto). El
issuer, el DNS y los certificados se migran en un cambio posterior.

## Decisión

1. **Passkey como segundo factor.** El login sigue siendo correo y contraseña.
   Si la identidad tiene passkeys, `/v1/auth/login` devuelve un challenge y los
   métodos disponibles (`totp`, `webauthn`). El assertion consume el mismo
   `mfa_challenges` que TOTP, por lo que sigue siendo de un solo uso, caduca y
   comparte throttle.
2. **Estado de ceremonia en servidor.** `webauthn_challenges` guarda el estado
   serializado de `webauthn-rs`, la identidad, la caducidad y los intentos. Un
   challenge de autenticación referencia el `mfa_challenges` de login. No se
   acepta estado enviado por el cliente.
3. **Credenciales separadas de la ceremonia.** `webauthn_credentials` pertenece
   a `neoid-identity` y guarda el `Passkey` serializado de `webauthn-rs`, el
   `credential_id` único y la etiqueta. `neoid-authn` ejecuta la ceremonia y usa
   los accesos transaccionales del módulo dueño.
4. **User verification obligatoria.** `webauthn-rs` solicita UV y el resultado
   se vuelve a comprobar con `AuthenticationResult::user_verified`. El MVP no
   acepta llaves de seguridad sin verificación de usuario.
5. **Configuración explícita.** `NEOID_WEBAUTHN_RP_ID`, `NEOID_WEBAUTHN_RP_ORIGIN`
   y `NEOID_WEBAUTHN_RP_NAME` habilitan la función. Si falta el RP ID o el
   origen, WebAuthn queda deshabilitado; una configuración parcial o un origen
   con IP es un error de arranque. El `RP ORIGIN` es el origen real de la
   consola, no el issuer.
6. **Passwordless fuera de este cambio.** Las credenciales residentes y el flujo
   descubrible no forman parte del MVP. La tabla, el identificador de RP y el
   almacén de credenciales quedan preparados para una fase posterior, pero no se
   anuncia login sin contraseña.

## Alternativas descartadas

- **Solo TOTP:** no cubre el objetivo de biometría y sincronización entre
  dispositivos.
- **Passkey como primer factor ahora:** exige resident keys, flujos de
  recuperación y una UX de descubrimiento que no están maduros en el MVP;
  además complica la convivencia con contraseña y TOTP.
- **Implementar WebAuthn a mano:** prohibido por las reglas del repositorio;
  se usa `webauthn-rs 0.6.2` (MPL-2.0).
- **Guardar el estado de ceremonia en cookie:** permite replay; queda prohibido.

## Consecuencias

- La sesión que completa una passkey tiene `amr` con `pwd` y `webauthn`, y
  `aal = 2`. OIDC emite esos valores sin cambios adicionales.
- Una passkey cuenta como segundo factor para `mfa_required`, para la política
  de administradores y para el gate de sesión.
- Alta, renombrado y borrado exigen contraseña actual y step-up cuando existe
  TOTP. El reset administrativo y el break-glass eliminan también las passkeys.
- El step-up admite TOTP o passkey. `require_step_up` exige una elevación fresca
  cuando la identidad tiene cualquiera de los dos factores, y la sesión expone
  `passkey_enabled` para que la consola elija el método disponible.
- `cleanup` purga challenges WebAuthn caducados o consumidos.

## Despliegue

1. Publicar la consola en `https://10-0-1-10.sslip.io` con un certificado válido.
2. Configurar `NEOID_WEBAUTHN_RP_ID=10-0-1-10.sslip.io` y
   `NEOID_WEBAUTHN_RP_ORIGIN=https://10-0-1-10.sslip.io`. Un nombre interno como
   `neoid.home.arpa` también sirve si el DNS y la CA interna están desplegados en
   todos los dispositivos.
3. Migrar después el issuer y los clientes (NeoDNS, NeoList). El `RP ID` no debe
   cambiar una vez registradas credenciales.
