# ADR-0018: Versionado de la master key y recifrado

- **Estado:** Aceptado
- **Fecha:** 2026-11-29
- **Decisores:** Responsable técnico de NeoID

## Contexto

Una única `security.master_key` protegía cuatro campos cifrados en tres tablas:
claves privadas de firma, secretos TOTP y las credenciales SMTP/OAuth2. El
procedimiento anterior solo recifraba `signing_keys`; cambiar la clave dejaba MFA
y correo inaccesibles. Además no había forma de convivir con dos generaciones
durante una migración ni de verificar que todos los datos se habían migrado.

## Decisión

### Generaciones por fila

- `signing_keys.key_version`
- `totp_factors.secret_key_version`
- `email_settings.password_key_version`
- `email_settings.oauth2_refresh_key_version`

Todas son `smallint NOT NULL DEFAULT 1` con `CHECK (key_version >= 1)`. Las filas
existentes quedan en la generación 1.

El formato del criptograma se versiona por separado con `crypto_version`:

- `signing_keys.crypto_version`
- `totp_factors.secret_crypto_version`
- `email_settings.password_crypto_version`
- `email_settings.oauth2_refresh_crypto_version`

La versión 1 es el formato heredado: SHA-256 y AAD antiguo (`factor_id` en TOTP,
constante en firma y **sin AAD** en correo). La versión 2 usa HKDF-SHA-256 con un
`info` por propósito y AAD ligado a la fila: `factor_id ‖ identity_id` en TOTP,
`kid` en firma y una etiqueta de columna en correo. Las escrituras nuevas usan
siempre la versión 2.

### Key ring y configuración

- `MasterKeyRing` resuelve el material de la versión activa y, opcionalmente, de
  la inmediatamente anterior. Cada módulo deriva la clave de propósito según
  `crypto_version`: SHA-256 heredado para la 1, HKDF-SHA-256 para la 2.
- `NEOID_MASTER_KEY_VERSION` declara la generación activa.
- `NEOID_MASTER_KEY_PREVIOUS` aporta la generación anterior durante la ventana de
  migración. Debe ser distinta de la activa, la versión debe ser al menos 2 y en
  producción ambas claves deben tener al menos 32 bytes.
- Una versión no resoluble produce un error explícito; no se degrada a una clave
  vacía ni a un `InvalidCode`.

### Criptogramas vacíos

En `email_settings`, `password_ciphertext` y `oauth2_refresh_ciphertext` son
opcionales. La versión describe el criptograma, así que **sin criptograma no es
autoritativa**: el arranque y `keys verify` solo consideran las columnas de versión
cuando el ciphertext correspondiente no es `NULL`. El recifrado normaliza además
las versiones de los pares vacíos a la generación y formato activos. Un ciphertext
con nonce ausente sigue siendo un error explícito y las restricciones SQL impiden
crear pares incompletos. TOTP y claves de firma no tienen este caso porque sus
columnas son `NOT NULL`.

### Recifrado y verificación

- `neoid-server keys reencrypt` migra las tres tablas. `signing_keys` se actualiza
  en una transacción bajo el advisory lock; `totp_factors` y `email_settings` se
  migran por lotes con `FOR UPDATE SKIP LOCKED`.
- La actualización condicional `WHERE key_version = $old AND crypto_version = $old`
  evita pisar una escritura concurrente. Las filas ya migradas se saltan: la
  operación es idempotente y reanudable.
- El mismo comando actualiza el formato heredado a la versión 2 aunque no cambie la
  generación de la master key. Tras aplicar la migración `0023` hay que ejecutarlo
  una vez con la clave actual.
- `--target-version` permite el recifrado inverso mientras la clave anterior siga
  configurada.
- `neoid-server keys verify` descifra todas las filas, comprueba la generación
  activa y el formato actual y, en OIDC, que la clave privada corresponde al
  `public_jwk`. Es de solo
  lectura y es la puerta para retirar `NEOID_MASTER_KEY_PREVIOUS`.

### Puerta de inscripción MFA

Una sesión con `mfa_enrollment_required` solo puede consultar su estado, inscribir
el factor, confirmarlo y cerrar sesión. La decisión vive en un único punto de
`neoid-api` (`ensure_enrollment`) y la aplican `CurrentSession`, `TenantScope`, el
middleware de permisos, la autorización OIDC y los handlers que leen el token
directamente. Las rutas de organización, administración y OAuth quedan cerradas
hasta completar la inscripción.

### Reset administrativo atómico

`reset_mfa` comprueba que el objetivo existe y no es el propio actor, desactiva el
factor, borra recovery codes y challenges, revoca todas las sesiones del usuario y
escribe `admin.user.mfa.reset` en **una sola transacción**. Si cualquier paso falla,
no se aplica ninguno. La identidad inexistente responde 404, el auto-reset 409 y un
fallo de auditoría 500 sin cambios persistidos. El aviso por correo se envía
después del commit y no condiciona la respuesta.

La auditoría conserva los UUID históricos aunque se borre una identidad u
organización: sus claves foráneas mutables se eliminaron para no romper la cadena.

### Errores y disponibilidad

- Correo deja de convertir un fallo de descifrado en credenciales vacías: falla
  cerrado y registra el error sin secretos.
- MFA distingue un fallo criptográfico de un código incorrecto. Ante un fallo
  criptográfico intenta los recovery codes, que no dependen de la master key, y no
  incrementa el throttle de login.
- El arranque comprueba que ninguna fila usa una versión que el ring no pueda
  resolver.

## Alternativas descartadas

- **Jerarquía KEK/DEK**: más capas, tablas de claves envueltas y una migración
  inicial del mismo tamaño. El volumen actual no lo justifica; puede adoptarse más
  adelante sin cambiar el formato de fila.
- **Solo recifrado completo sin versiones**: obliga a parar escrituras o a un
  todo-o-nada y no permite reanudar ni revertir.

## Consecuencias

- La rotación de la master key es una operación de configuración más CLI, no un
  cambio de código.
- El operador debe conservar la clave anterior hasta que `keys verify` pase y
  completar el rolling restart antes de verificar.
- Cambiar de nuevo la derivación o el AAD exige una nueva `crypto_version` y una
  migración de formato; la versión 2 es la actual.

## Referencias

- [ADR-0017](0017-key-rotation.md)
- [Auditoría de rotación](../audits/master-key-rotation-audit.md)
- [Controles de seguridad](../security/controls.md)
