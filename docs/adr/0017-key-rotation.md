# ADR-0017: Rotación de claves de firma y master key

- **Estado:** Aceptado
- **Fecha:** 2026-11-28
- **Actualizado:** 2026-11-29
- **Decisores:** Responsable técnico de NeoID

## Contexto

`signing_keys` guarda la clave RS256 actual, cifrada con la master key. Hay dos
operaciones distintas que no deben confundirse:

1. **Rotar el material de firma**: cambia la clave RSA y el `kid`, sin tocar la
   master key.
2. **Rotar la master key**: cambia la clave que protege los datos en reposo
   (claves de firma, secretos TOTP y credenciales de correo), sin cambiar el
   material de firma ni los `kid`.

La versión anterior de este ADR describía la rotación de la master key como
transaccional y limitada a `signing_keys`. Eso era incompleto y peligroso: MFA y
correo quedaban ilegibles. El diseño vigente se detalla en
[ADR-0018](0018-master-key-versioning.md).

## Decisión

### Claves de firma

- Estados `current`, `next` y `retired`.
- `neoid-server keys rotate`:
  1. retira la `current`,
  2. promueve la `next` si existe o crea una nueva `current`,
  3. crea una nueva `next`.
- El JWKS publica `current`, `next` y las retiradas durante **1 día**, ventana
  superior a la vida de los access tokens (10 minutos) y al máximo configurable de
  refresh (24 horas). Los tokens se verifican por `kid` contra cualquier clave
  publicada.
- El servidor recarga el conjunto como máximo cada 5 segundos, sin reinicio.
- `keys rotate` es seguro con el servidor en marcha: todas las escrituras pasan
  por el advisory lock `neoid.oidc.keys`.

### Master key

- Cada fila cifrada guarda su `key_version`; la configuración declara la versión
  activa y, durante la transición, la clave anterior.
- `neoid-server keys reencrypt` recifra `signing_keys`, `totp_factors` y
  `email_settings` con la versión activa (o con la anterior si se usa
  `--target-version`).
- `neoid-server keys verify` comprueba que todas las filas descifran, usan la
  versión activa y, en OIDC, que la clave privada corresponde al `public_jwk`.
- `serve` descifra una muestra de cada almacén antes de abrir el puerto: detecta
  una master key equivocada con la misma versión, que la comprobación de
  versiones no puede ver.
- La rotación es idempotente y reanudable: las filas ya migradas se saltan.
- La clave anterior se retira solo después de que `keys verify` pase.

### Configuración

- `NEOID_MASTER_KEY`: clave activa.
- `NEOID_MASTER_KEY_VERSION`: generación activa (por defecto 1).
- `NEOID_MASTER_KEY_PREVIOUS`: clave anterior, solo durante la rotación.
- `NEOID_MASTER_KEY_NEW[_FILE]` se elimina. Es un cambio incompatible del CLI:
  el operador configura la clave nueva y la anterior en el mismo fichero que lee
  el servidor. El CHANGELOG lo documenta.

## Consecuencias

- Rotar el material de firma no invalida access tokens ni ID tokens vigentes.
- Rotar la master key no cambia el material de firma ni los `kid`.
- MFA y correo siguen funcionando durante y después de la rotación; los recovery
  codes, que son hashes, no necesitan migración.
- La rotación requiere un rolling restart para que todas las instancias conozcan
  la versión activa y la anterior.
- Perder la master key activa y la anterior antes de completar la migración
  destruye los datos cifrados; el backup de ambas es obligatorio.
- Cada rotación emite eventos `crypto.master_key.rotation.*` y
  `crypto.master_key.verification.*`; la rotación de material emite
  `oidc.keys.rotated`.

## Referencias

- [ADR-0018: versionado de la master key](0018-master-key-versioning.md)
- [Perfil OIDC](../security/oidc-profile.md)
- [Eventos de auditoría](../security/audit-events.md)
- [Auditoría de rotación](../audits/master-key-rotation-audit.md)
