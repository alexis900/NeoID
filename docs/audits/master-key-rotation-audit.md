# Auditoría — Rotación de la Master Key

- **Fecha:** 2026-11-28
- **Commit auditado:** `5fa4e52` (`main`)
- **Alcance:** dependencias criptográficas de `security.master_key`, procedimiento
  `neoid-server keys reencrypt`, datos cifrados en reposo y capacidad de rotar la
  clave sin pérdida de disponibilidad ni de secretos.
- **Método:** lectura estática del código, migraciones y documentación; cinco
  investigaciones independientes en paralelo y contraste posterior; ejecución de
  tests unitarios sin base de datos.
- **Restricciones respetadas:** no se modificó código, migraciones ni datos; no se
  ejecutaron migraciones ni comandos de rotación; no se abrieron issues ni PRs.

---

## 1. Resumen ejecutivo

**La hipótesis inicial se confirma para MFA y correo, y se descarta para las claves
de firma OIDC.**

La master key protege **cuatro campos cifrados en tres tablas**:

| Dominio | Tabla | Campos |
|---|---|---|
| OIDC | `signing_keys` | `private_key_ciphertext`, `private_key_nonce` |
| MFA | `totp_factors` | `secret_ciphertext`, `secret_nonce` |
| Correo | `email_settings` | `password_ciphertext/_nonce`, `oauth2_refresh_ciphertext/_nonce` |

El comando `neoid-server keys reencrypt` **solo recifra `signing_keys`**
(`crates/neoid-server/src/main.rs:147-161` →
`crates/neoid-oidc/src/server/keys.rs:132-167`). No existe ningún procedimiento para
recifrar secretos TOTP ni credenciales SMTP/OAuth2.

Consecuencia verificada: ejecutar el procedimiento documentado, cambiar
`NEOID_MASTER_KEY` y reiniciar deja **inaccesibles todos los secretos TOTP** y **todas
las credenciales de correo**. El servidor arranca (MFA y correo no descifran al
iniciar), pero:

- todo usuario con MFA confirmado recibe `401 Unauthorized` al introducir un código
  correcto y queda bloqueado, incluido el step-up y la recuperación;
- el correo de verificación, recuperación e invitación deja de enviarse, y los
  errores se convierten en credenciales vacías sin diagnóstico.

La rotación actual **no es segura como rotación global de la master key**. Es segura
únicamente para las claves de firma OIDC, siempre que se ejecute `keys reencrypt` y
se reinicie con la clave nueva.

Además se han encontrado dos defectos colaterales de MFA que agravan el bloqueo:
la confirmación de enrollment acepta un código inválido y los recovery codes no son
alcanzables cuando falla el descifrado.

---

## 2. Arquitectura criptográfica actual

### 2.1 Una clave, tres derivaciones ad hoc

No existe jerarquía KEK/DEK ni versión de clave. Cada módulo deriva una clave
AES-256 distinta con SHA-256 plano y una etiqueta de dominio, con **orden
inconsistente** y sin HKDF:

| Propósito | Derivación | AAD | Nonce | Evidencia |
|---|---|---|---|---|
| OIDC | `SHA256("neoid.oidc.signing.v1" ‖ master_key)` | constante `"neoid.oidc.key.v1"` | 12 B `OsRng` | `crates/neoid-oidc/src/server/keys.rs:245-281` |
| MFA | `SHA256(master_key ‖ "neoid.mfa.v1")` | `factor_id` | 12 B `getrandom` | `crates/neoid-authn/src/mfa.rs:124-130,160-182` |
| Correo | `SHA256(master_key)` **sin etiqueta** | **ninguno** | 12 B `getrandom` | `crates/neoid-email/src/lib.rs:322-346` |

La etiqueta de correo ausente y el uso de SHA-256 en lugar de HKDF ya estaban
aceptados como riesgo bajo en
`docs/security/reviews/2026-11-26-email-invitations.md:35`, pero la revisión no
contempló el impacto de rotación.

### 2.2 Sin versión de clave ni lectura dual

Ninguna tabla guarda con qué generación de master key se cifró cada fila. El
criptograma es AES-GCM crudo, sin cabecera de versión ni propósito
(`migrations/0010_email_settings.sql:9-10`, `0011_email_oauth2.sql:6-7`,
`0013_mfa.sql:6-7`, `0020_applications_oidc.sql:200-201`). Por tanto:

- no se puede descifrar con clave vieja y nueva durante una migración;
- no se distingue «clave equivocada» de «dato corrupto»;
- no se puede detectar un estado mixto;
- no hay rollback tras un recifrado parcial.

### 2.3 Dónde se construye cada servicio

| Servicio | Construcción | Evidencia |
|---|---|---|
| MFA | `AppState::with_master_key` → `MfaService::new` | `crates/neoid-api/src/state.rs:281-287`, `crates/neoid-server/src/main.rs:74` |
| Correo | `EmailSettingsService::new` | `crates/neoid-server/src/main.rs:60-61,231` |
| OIDC | `OidcService::new` → `load_keys` | `crates/neoid-api/src/state.rs:221-237`, `crates/neoid-server/src/main.rs:76-78` |

Solo OIDC descifra al arrancar. Si la master key no corresponde, `load_keys` falla y
`serve()` aborta (`crates/neoid-oidc/src/server/mod.rs:58`,
`crates/neoid-server/src/main.rs:76-78`). MFA y correo arrancan aunque la clave sea
incorrecta: el fallo aparece en la primera operación real.

---

## 3. Inventario de datos cifrados

| Dato | Servicio | Tabla/campo | Algoritmo | Clave | Cifra | Descifra | Depende de MK | Migración actual | Tests |
|---|---|---|---|---|---|---|---|---|---|
| Contraseña SMTP | Correo | `email_settings.password_ciphertext/_nonce` | AES-256-GCM | `SHA256(mk)` | `lib.rs:330-338` (desde `:387`) | `lib.rs:340-346` (desde `:535-540`) | **Sí** | **Ninguna** | round-trip parcial, sin descifrado exacto |
| Refresh token OAuth2 | Correo | `email_settings.oauth2_refresh_ciphertext/_nonce` | AES-256-GCM | `SHA256(mk)` | `lib.rs:330-338` (desde `:395`, `:465`, `:503`) | `lib.rs:340-346` (desde `:541-546`) | **Sí** | **Ninguna** | cifrado en reposo, sin rotación |
| Secreto TOTP | MFA | `totp_factors.secret_ciphertext/_nonce` | AES-256-GCM + AAD=`factor_id` | `SHA256(mk ‖ "neoid.mfa.v1")` | `mfa.rs:160-168` (desde `:250`) | `mfa.rs:170-182` (desde `:531`) | **Sí** | **Ninguna** | round-trip en una sola instancia |
| Clave privada RS256 | OIDC | `signing_keys.private_key_ciphertext/_nonce` | AES-256-GCM + AAD constante | `SHA256("neoid.oidc.signing.v1" ‖ mk)` | `keys.rs:252-267` (desde `:195`) | `keys.rs:269-281` (desde `:149`, `:228`) | **Sí** | **Sí**: `keys reencrypt` | recifrado + recarga (`oidc_api.rs:908-929`) |

### 3.1 Datos descartados (hash o dato público, no requieren recifrado)

| Dato | Campo | Motivo | Evidencia |
|---|---|---|---|
| Contraseña de identidad | `password_credentials.password_hash` | Argon2id, hash | `crates/neoid-authn/src/password.rs:82-99` |
| Token de sesión | `sessions.token_hash` | SHA-256 de 256 bits | `crates/neoid-identity/src/token.rs:32-33` |
| Challenge MFA | `mfa_challenges.token_hash` | SHA-256 | `mfa.rs:343,376` |
| Recovery codes | `recovery_codes.code_hash` | SHA-256 de 128 bits aleatorios | `mfa.rs:657-668` |
| Tokens de email e invitación | `email_tokens.token_hash`, `organization_invitations.token_hash` | SHA-256 | `crates/neoid-identity/src/service.rs`, `crates/neoid-organizations/src/membership.rs` |
| Client secret OAuth2 | `oauth_clients.client_secret_hash` | SHA-256 + comparación constante | `crates/neoid-applications/src/service.rs:300,503-504` |
| Authorization codes / refresh OIDC | `authorization_codes.code_hash`, `refresh_tokens.token_hash` | SHA-256 | `migrations/0020_applications_oidc.sql:125,163` |
| Denylist de acceso | `access_token_revocations.jti` | UUID, no secreto | `migrations/0020_applications_oidc.sql` |
| `state`/`nonce` OIDC | `authorization_requests` | Valores de protocolo, no secretos en reposo | `migrations/0020_applications_oidc.sql` |
| Throttle | `throttle_entries.key` | SHA-256 sin clave | `crates/neoid-authn/src/throttle.rs:184-192` |
| Cadena de auditoría | `audit_events.hash/prev_hash` | SHA-256 encadenado sin clave | `crates/neoid-audit/src/lib.rs:456-472` |
| JWK público | `signing_keys.public_jwk` | Dato público | `keys.rs:186-194` |
| Secretos de despliegue | `NEOID_DATABASE_URL`, `NEOID_EMAIL_OAUTH2_CLIENT_SECRET`, `master_key` | Viven en configuración o secretos de Docker/systemd, no en la BD ni cifrados con la MK | `config.rs:631-655`, `compose.yaml:24-25` |

**Conclusión del inventario:** los cuatro campos de la primera tabla son
**CONFIRMADOS**; no hay datos en estado «probable» que dependan de la master key.

---

## 4. Dependencias verificadas

### 4.1 MFA — CONFIRMADO

1. `MfaService::new` deriva la clave una sola vez desde la master key
   (`mfa.rs:124-130`).
2. `start_enrollment` cifra el secreto con AAD=`factor_id` (`mfa.rs:248-261`).
3. `verify_identity_code_in` descifra antes de probar recovery codes:
   `verify_factor_row` usa `self.decrypt(...)?` (`mfa.rs:531`), y el `?` de
   `verify_identity_code_in` (`mfa.rs:487`) impide llegar a la rama de recovery
   (`mfa.rs:503-519`).
4. Cualquier fallo de AEAD se traduce a `MfaError::InvalidCode`
   (`mfa.rs:170-182`, `:531`), que la API convierte en `401 Unauthorized`
   (`crates/neoid-api/src/auth.rs:593-595`).
5. `has_active_factor` y `status` solo consultan SQL (`mfa.rs:185-229`), así que
   siguen diciendo «MFA activo» aunque el secreto sea indescifrable.
6. No existe ninguna escritura de `secret_ciphertext` fuera de `mfa.rs`; no hay
   función de recifrado.

**Resultado:** rotar la master key y reiniciar bloquea a todos los usuarios con
factor confirmado. El código correcto devuelve 401, el challenge se quema tras 5
intentos y el throttle de login se activa.

### 4.2 Correo — CONFIRMADO

1. `EmailSettingsService::new` deriva `SHA256(master_key)` (`lib.rs:322-328`).
2. `encrypt` no usa AAD y usa `expect` ante fallo (`lib.rs:330-338`).
3. `decrypt` devuelve `Option` y silencia el error con `.ok()?`
   (`lib.rs:340-346`).
4. `resolved()` aplica `unwrap_or_default()`: una contraseña o refresh token
   indescifrable se convierte en cadena vacía (`lib.rs:535-546`).
5. Si la consulta a BD falla o no hay fila, `resolved()` devuelve la configuración
   TOML de arranque (`lib.rs:519-530`); es un fallback distinto del anterior.
6. `DynamicMailer::inner` usa el refresh vacío y falla al pedir el access token
   (`lib.rs:616-631`); con contraseña SMTP vacía falla la autenticación.

**Resultado:** tras la rotación, el correo deja de funcionar sin un error explícito
de «master key incorrecta». La única recuperación es volver a introducir la
contraseña o repetir el flujo OAuth2.

### 4.3 OIDC — CONFIRMADO (cubierto)

1. `load_keys` descifra todas las filas vigentes y exige una `current`
   (`keys.rs:48-92`).
2. `keys rotate` cambia material y estados; **no** cambia la master key
   (`keys.rs:96-129`).
3. `keys reencrypt` descifra con la clave actual y recifra con
   `NEOID_MASTER_KEY_NEW[_FILE]` en una sola transacción, bajo
   `pg_advisory_xact_lock('neoid.oidc.keys')` (`keys.rs:132-174`,
   `main.rs:147-177`).
4. Si una fila no descifra, la transacción aborta y no se escribe nada
   (`keys.rs:149-165`).
5. El servidor mantiene el `KeySet` en memoria y lo recarga como máximo cada 5 s;
   `jwks()` ignora el error de recarga con `let _ =` (`mod.rs:71-83,120`).

**Resultado:** para `signing_keys`, la rotación es atómica y fail-closed. No hay
pérdida de claves ni cambio de `kid`, por lo que los tokens vigentes siguen siendo
verificables. Limitaciones: no hay versión de clave, no se verifica el resultado
post-commit y una fila corrupta bloquea toda la operación.

### 4.4 Otras rutas — DESCARTADO

Los tokens de sesión, email, invitación, autorización, refresh OIDC, client secrets,
recovery codes, throttle y la cadena de auditoría se almacenan como hash SHA-256 o
son datos públicos. **No dependen de la master key y no necesitan recifrado.**

---

## 5. Hallazgos por severidad

### P0 — Crítico

#### F-01. La rotación de master key destruye MFA para todos los usuarios con factor confirmado

- **Evidencia:** `crates/neoid-server/src/main.rs:147-161` solo invoca
  `neoid_oidc::reencrypt_signing_keys`; `crates/neoid-oidc/src/server/keys.rs:139-141`
  consulta únicamente `signing_keys`. `mfa.rs:124-130` deriva la clave TOTP de la
  master key y `mfa.rs:531` la usa para descifrar.
- **Impacto:** bloqueo total de login con MFA, step-up y confirmación de enrollment.
  El error mostrado es `401 Unauthorized`, indistinguible de un código incorrecto.
- **Clasificación:** CONFIRMADO.
- **Causa raíz:** el procedimiento se presentó como rotación global, pero solo cubre
  firma.

### P1 — Alto

#### F-02. La rotación deja inoperativas las credenciales de correo

- **Evidencia:** `lib.rs:322-346`, `lib.rs:535-546`, `lib.rs:616-631`.
- **Impacto:** fallan verificación de email, recuperación de contraseña, invitaciones
  y avisos de seguridad. Un refresh token OAuth2 queda inservible y obliga a repetir
  el device flow.
- **Clasificación:** CONFIRMADO. Ya advertido en `docs/adr/0010-email-oauth2.md:44`.

#### F-03. `confirm_enrollment` acepta cualquier código no vacío

- **Evidencia:** `mfa.rs:304-313`: `verify_factor_row` devuelve `Option<i64>` y el
  resultado `None` no se comprueba; se ejecuta el `UPDATE ... confirmed_at = now()`
  con `last_used_step = NULL`. La API solo valida que el código no esté vacío
  (`crates/neoid-api/src/mfa.rs:145`).
- **Impacto:** se confirma el factor sin demostrar posesión del secreto; un error
  tipográfico deja al usuario con MFA activo y sin código válido. Es un fallo de
  seguridad independiente de la rotación.
- **Clasificación:** CONFIRMADO.

#### F-04. Los recovery codes no son un fallback ante fallo criptográfico

- **Evidencia:** `mfa.rs:487` propaga el error de `verify_factor_row` antes de la
  rama de recovery de `mfa.rs:503-519`.
- **Impacto:** aunque los hashes de recovery sobreviven a la rotación, son
  inalcanzables si el descifrado falla. Se elimina la última vía de acceso.
- **Clasificación:** CONFIRMADO.

#### F-05. No hay recuperación administrativa de MFA

- **Evidencia:** `DELETE /v1/auth/mfa` exige step-up fresco y contraseña
  (`crates/neoid-authn/src/service.rs:443-464`); `neoid-admin` solo reporta el estado
  (`crates/neoid-admin/src/lib.rs:81,326`), no lo desactiva. El reset de contraseña no
  toca MFA y revoca sesiones (`service.rs:739-813`).
- **Impacto:** tras F-01 o F-04, la única salida es SQL manual no documentado.
- **Clasificación:** CONFIRMADO.

### P2 — Medio

#### F-06. Sin versión de clave ni lectura dual

- **Evidencia:** migraciones `0010`, `0011`, `0013`, `0020`; ausencia de
  `key_version` en las tablas y de cabecera en el criptograma.
- **Impacto:** imposibilita migración gradual, reanudación y detección de estado
  mixto; obliga a todo-o-nada o a parada de servicio.
- **Clasificación:** CONFIRMADO.

#### F-07. Errores criptográficos silenciados o disfrazados

- **Evidencia:** correo `lib.rs:340-346,535-546`; MFA `mfa.rs:181,531`; OIDC
  `mod.rs:120`.
- **Impacto:** una clave incorrecta se diagnostica como «código inválido» o
  «credenciales vacías», y el fallo de recarga de JWKS no se registra.
- **Clasificación:** CONFIRMADO.

#### F-08. Sin verificación post-commit ni validación de la clave nueva

- **Evidencia:** `main.rs:167-177` solo lee `NEOID_MASTER_KEY_NEW`; no aplica la
  validación de producción de `config.rs:611-616`, no comprueba que la clave nueva
  descifra lo recifrado y no deja ruta de vuelta. `keys.rs:150-166` no re-descifra.
- **Impacto:** un error de tecleo o una clave nueva perdida tras el commit deja las
  claves de firma irrecuperables; MFA y correo siguen en la clave vieja.
- **Clasificación:** CONFIRMADO.

#### F-09. AAD no liga la fila en OIDC ni correo

- **Evidencia:** OIDC usa AAD constante (`keys.rs:262,277`) y no compara la clave
  privada con `public_jwk` (`keys.rs:223-243`); correo no usa AAD
  (`lib.rs:335,343`); MFA liga `factor_id` pero no `identity_id`
  (`mfa.rs:250,531`).
- **Impacto:** un atacante con escritura en BD puede intercambiar criptogramas entre
  filas o reasignar un factor; no permite forjar sin la master key, pero sí DoS o
  misbinding. El threat model contempla al atacante con acceso a BD
  (`docs/security/threat-model.md:76`).
- **Clasificación:** CONFIRMADO (impacto limitado).

#### F-10. KDF ad hoc y etiquetas inconsistentes

- **Evidencia:** `keys.rs:245-250`, `mfa.rs:124-130`, `lib.rs:322-328`.
- **Impacto:** deuda criptográfica; no hay colisión práctica entre propósitos, pero
  el patrón no es extensible ni versionable. Aceptado como bajo en la revisión de
  correo, sin plan de migración.
- **Clasificación:** CONFIRMADO.

#### F-11. Nonce sin validación de longitud

- **Evidencia:** `keys.rs:273-277` y `lib.rs:343` pasan el nonce a
  `Nonce::from_slice` sin comprobar 12 bytes; MFA sí valida (`mfa.rs:172`).
- **Impacto:** una columna truncada o corrupta provoca panic por petición (DoS) y
  aborta el CLI. Comportamiento de panic **PROBABLE** según la versión de
  `aes-gcm`/`generic-array`; la ausencia de validación es CONFIRMADA.
- **Clasificación:** CONFIRMADO (validación); PROBABLE (panic).

#### F-12. Concurrencia no resuelta para MFA y correo

- **Evidencia:** el advisory lock de `keys.rs:169-174` solo protege `signing_keys`.
  No hay bloqueo ni versión para `totp_factors` ni `email_settings`.
- **Impacto:** al extender el recifrado sin versionado, una escritura concurrente
  podría quedar cifrada con la clave vieja y perderse en la migración.
- **Clasificación:** CONFIRMADO (diseño actual); se convierte en crítico al
  implementar el recifrado.

#### F-21. La clave nueva se recorta de forma distinta que la clave cargada

- **Evidencia:** `new_master_key()` aplica `trim_end()` al contenido de
  `NEOID_MASTER_KEY_NEW_FILE` (`crates/neoid-server/src/main.rs:167-177`), mientras
  que la carga de configuración de `NEOID_MASTER_KEY_FILE` solo elimina `\n` y `\r`
  (`crates/neoid-core/src/config.rs:679-687`). `trim_end()` elimina también espacios
  y tabuladores.
- **Impacto:** si el fichero de la clave nueva termina en un espacio o tabulador, el
  recifrado usa una clave distinta de la que el servidor cargará después. El
  resultado es exactamente el fallo que esta auditoría investiga: datos recifrados
  con una clave que no se puede reconstruir desde la configuración.
- **Clasificación:** CONFIRMADO (diferencia de comportamiento); impacto PROBABLE
  (depende de cómo se haya generado el fichero).

### P3 — Bajo / documental

| ID | Hallazgo | Evidencia |
|---|---|---|
| F-13 | Documentación contradictoria: ADR-0017, `controls.md:93` y `CHANGELOG.md:11` describen rotación global; `deployment.md:96` reconoce que no existe; ADR-0010:44 admite la pérdida del refresh | `docs/adr/0017-key-rotation.md:26-29`, `docs/security/controls.md:93`, `docs/deployment.md:96` |
| F-14 | Evento `oidc.master_key.rotated` con recurso `"signing"` sugiere un alcance global | `main.rs:156-159`, `docs/security/audit-events.md:91` |
| F-15 | `keys reencrypt` no valida la clave nueva con las reglas de producción | `main.rs:167-177` vs `config.rs:611-616` |
| F-16 | El drill de restauración no descifra nada; un backup con otra master key pasa la verificación | `scripts/restore-verify.sh` (solo `count(*)`) |
| F-17 | Secretos TOTP desactivados y claves retiradas se retienen indefinidamente | `mfa.rs:546-565`, ADR-0017:34 |
| F-18 | `mfa_required` de organización no se evalúa en login | `crates/neoid-organizations/src/policy.rs:17` |
| F-19 | `deploy/secrets` queda en 0644 frente a 0400 documentado; es intencional para el contenedor UID 65532, pero la documentación no lo explica en el mismo sitio | `scripts/dev-secrets.sh:39-41`, `docs/security/controls.md:145` |
| F-20 | `Secret(String)` no usa `zeroize`; el PEM y el secreto TOTP permanecen en memoria hasta el drop | `config.rs:32-64`, `keys.rs:149-151`, `mfa.rs:531-532` |
| F-22 | Controles documentados no implementados o desactualizados: «envelope encryption» inexistente, JWKS «TTL + 5 min» frente a 1 día real, `secrecy`/`zeroize` ausentes y backup «probado» sin descifrado | `docs/security/threat-model.md:61`, `docs/security/controls.md:142-146,152` |
| F-23 | `AuditService::record_allowed` descarta metadata (`json!({})`); los eventos de rotación no pueden registrar versiones ni conteos sin añadir una API nueva | `crates/neoid-audit/src/lib.rs:118-136` |

---

## 6. Escenarios de pérdida de disponibilidad

### E-01. Procedimiento documentado completo (fallo confirmado)

1. `neoid-server keys reencrypt` con `NEOID_MASTER_KEY_NEW`.
2. Se actualiza `NEOID_MASTER_KEY` y se reinicia.
3. OIDC funciona; **MFA queda bloqueado** y **el correo deja de enviar**.
4. El operador no recibe un error de arranque: el fallo aparece en el primer login
   con MFA y en el primer envío.

### E-02. Cambiar la clave sin `keys reencrypt` (fallo seguro)

`OidcService::new` no puede descifrar `signing_keys` y `serve()` aborta. Es un fallo
cerrado y ruidoso, pero deja el servicio caído hasta revertir la configuración.

### E-03. `keys reencrypt` con la clave antigua incorrecta

La transacción aborta sin escribir (`keys.rs:149-165`). El mensaje es genérico
(«cannot re-encrypt the signing keys») y no distingue clave incorrecta de fila
corrupta. Si el operador asume éxito y cambia la configuración, el servidor no
arranca.

### E-04. Clave nueva perdida tras el commit

Las claves de firma quedan recifradas con una clave que ya no se posee. MFA y correo
siguen con la clave vieja. Es una pérdida parcial e irreversible de las claves de
firma; los tokens vigentes caducan y habría que generar claves nuevas.

### E-05. Estado mixto por backup o intervención manual

Restaurar un backup con otra generación de clave, o mezclar filas recifradas y no
recifradas, produce fallos en tiempo de ejecución sin forma de detectar qué fila usa
qué clave. No hay comando de diagnóstico.

### E-06. Rolling restart con la clave nueva

Las instancias antiguas conservan el `KeySet` en memoria y siguen firmando y
publicando su JWKS; las nuevas cargan el mismo material (el recifrado no cambia
`kid`), así que la firma sigue siendo válida. El riesgo es de divergencia si una
instancia antigua intenta recargar y falla: `jwks()` ignora el error
(`mod.rs:120`) y no hay log ni métrica.

---

## 7. Diseño propuesto

### 7.1 Alternativas evaluadas

| Criterio | A. Recifrado completo | B. Jerarquía KEK/DEK | C. Migración gradual |
|---|---|---|---|
| Seguridad | Alta: una sola clave, sin capa extra | Alta: DEK por propósito, KEK solo envuelve DEK | Alta: misma criptografía + versionado |
| Complejidad | Baja | Alta: tabla de DEK, wrapping, versionado, migración inicial | Media: `key_version` por fila + lectura dual |
| Impacto en producción | Requiere parada o bloqueo de escrituras | Rotación de KEK casi instantánea tras la migración inicial | Sin parada; escrituras con clave nueva y lecturas con ambas |
| Compatibilidad | Total si se mantiene el formato | Requiere migrar todo el formato | Total con `key_version` por defecto 1 |
| Recuperación ante fallos | Todo-o-nada; un fallo deja la clave vieja | Un fallo al rewrappear DEK es atómico | Reanudable por lotes; filas ya migradas se saltan |
| Coste operativo | Ventana de mantenimiento | Alto: nueva jerarquía y runbook | Medio: runbook de dos claves y verificación |

### 7.2 Decisión: A + C (recifrado completo por lotes con versión de clave y lectura dual)

Se descarta B por ahora. El volumen actual es mínimo (una fila de correo, un factor
por usuario, un puñado de claves de firma), por lo que una jerarquía KEK/DEK añade
tablas, wrapping y estados sin un beneficio proporcional. Además, B no elimina la
necesidad de una migración inicial del mismo tamaño. La opción A+C resuelve el
problema con una sola capa criptográfica y deja la puerta abierta a B en el futuro
sin cambiar el formato de fila si se versiona correctamente.

### 7.3 Componentes del diseño

1. **Versión por fila.** Añadir `key_version smallint NOT NULL DEFAULT 1` a:
   - `totp_factors.secret_key_version`
   - `email_settings.password_key_version`
   - `email_settings.oauth2_refresh_key_version`
   - `signing_keys.key_version`

   Cada par ciphertext/nonce se escribe con la versión activa. El valor 1 representa
   los datos existentes.

2. **Configuración de dos claves.** Añadir a `SecurityConfig`:
   - `master_key_version` (entero, por defecto 1);
   - `master_key_previous` (opcional, `Secret`).

   Reglas: `master_key_version >= 1`; si hay clave anterior, la versión debe ser
   `>= 2` y la clave anterior no puede ser igual a la actual. En producción se
   aplican las mismas reglas de longitud a ambas. `Debug` sigue redactando.

3. **Key ring.** Un tipo `MasterKeyRing` en `neoid-core` que resuelve **material**
   por versión, sin mover la criptografía a `neoid-core`:
   - versión activa → `master_key`;
   - versión `activa - 1` → `master_key_previous`;
   - cualquier otra → `CryptoError::UnsupportedVersion`.

   Cada servicio recibe el ring, no una `&str`, y **conserva su derivación actual**
   (`SHA-256` con su etiqueta y su AAD) para no cambiar los bytes de clave ni romper
   los datos existentes. Centralizar las tres derivaciones es un refactor posterior.

4. **Sobre autodescriptivo (diferido).** No se introduce cabecera en la primera
   iteración: la columna `key_version` es la fuente de verdad y evita reescribir el
   formato. La cabecera `b"neoid:v1:" ‖ purpose` queda para el PR-9, junto con HKDF y
   el AAD ligado a fila.

5. **Errores explícitos.** `CryptoError` con variantes `UnsupportedVersion`,
   `MissingPreviousKey`, `Decrypt`, `InvalidNonce`. MFA lo mapea a un error
   operativo distinto de `InvalidCode`; correo falla cerrado; OIDC registra el fallo
   y expone una métrica.

6. **CLI único.** `neoid-server keys reencrypt` pasa a recifrar los tres almacenes
   (o se añade `neoid-server master-key rotate` y se deja `keys` para firma). Debe:
   - usar la configuración (`master_key`, `master_key_version`, `master_key_previous`)
     en lugar de leer `NEOID_MASTER_KEY_NEW` por su cuenta; el alias
     `NEOID_MASTER_KEY_NEW[_FILE]` se elimina y el CHANGELOG lo documenta como
     cambio incompatible;
   - rechazar `old == new`, versiones no consecutivas y claves que no cumplan las
     reglas de producción (longitud y `_FILE` con el **mismo** recorte que la carga
     de configuración);
   - validar la clave anterior descifrando una fila de muestra por almacén y la nueva
     con un round-trip cifrar/descifrar;
   - migrar `signing_keys` en una sola transacción bajo el advisory lock actual
     (pocas filas, se conserva la atomicidad); migrar `totp_factors` y
     `email_settings` por lotes (por ejemplo 100 filas) con una transacción por lote,
     `FOR UPDATE SKIP LOCKED` y `WHERE id = $1 AND key_version = $old`;
   - ser idempotente: las filas ya en la versión activa se saltan;
   - soportar `--target-version <n>` para el recifrado inverso de rollback; el
     destino solo puede ser la versión activa o la anterior, que son las que el ring
     resuelve;
   - reportar las claves retiradas de OIDC fuera de la ventana que no se puedan
     descifrar, sin bloquear la rotación de las claves vivas;
   - registrar `from_version`, `to_version`, `purpose`, `rows` y resultado en
     auditoría, sin material de clave;
   - devolver código de salida distinto de cero si queda alguna fila sin migrar.

7. **Verificación.** `neoid-server keys verify`:
   - cuenta filas por `key_version` en los tres almacenes;
   - omite los pares `ciphertext`/`nonce` nulos de correo (no configurados);
   - descifra todas las filas (el volumen actual lo permite) con el ring;
   - en OIDC, comprueba además que la clave privada descifrada corresponde al
     `public_jwk` publicado;
   - es de solo lectura y falla si queda una fila en versión anterior o si alguna no
     descifra;
   - es el requisito para retirar `master_key_previous`.

8. **Concurrencia.** Las escrituras normales usan siempre la versión activa. El
   recifrado usa bloqueo por fila y no bloquea lecturas. Un advisory lock por
   propósito evita dos migraciones simultáneas. La condición
   `WHERE key_version = $old` resuelve la carrera con una escritura concurrente. En
   despliegues con varias instancias, el rolling restart debe completarse antes de
   `keys verify`; una instancia antigua que siga escribiendo en v1 se detecta en la
   verificación.

9. **Auditoría.** `AuditService::record_allowed` descarta la metadata
   (`crates/neoid-audit/src/lib.rs:118-136`), así que el PR debe añadir un método
   público con metadata (o un `record_crypto`) antes de emitir los eventos. Sustituir
   el evento ambiguo por:
   - `crypto.master_key.rotation.started`
   - `crypto.master_key.rotation.completed`
   - `crypto.master_key.rotation.failed`
   - `crypto.master_key.verification.completed`

   Mantener `oidc.keys.rotated` para la rotación de material de firma.

10. **Documentación.** Nuevo ADR-0018, actualización de ADR-0017, `controls.md`,
    `oidc-profile.md`, `deployment.md` y CHANGELOG. El runbook debe dejar claro que
    `keys rotate` (material) y la rotación de master key (KEK) son operaciones
    distintas.

11. **Arranque fail-fast.** Al construir el `MasterKeyRing`, el servidor debe
    comprobar que no existen filas con una versión que el ring no pueda resolver. Si
    `master_key_previous` falta y quedan filas v1, el proceso aborta con
    `MissingPreviousKey` en lugar de arrancar y fallar en el primer login. Esto
    corrige la asimetría actual entre OIDC (falla al arrancar) y MFA/correo (fallan
    en uso).

12. **Secretos de despliegue.** `compose.yaml` debe montar
    `NEOID_MASTER_KEY_PREVIOUS_FILE` como secreto (`master_key_previous`) y
    `scripts/dev-secrets.sh` solo lo genera bajo petición. `neoid.toml.example` y
    `deploy/neoid.toml` documentan `master_key_version` y la ausencia de
    `master_key_previous` en estado estable.

### 7.4 Mapa de requisitos

| Requisito | Cómo lo cumple |
|---|---|
| 1. Ningún secreto inaccesible | Recifrado de los tres almacenes + lectura dual |
| 2. MFA sigue funcionando | `secret_key_version` + clave anterior durante la ventana |
| 3. Refresh OAuth2 utilizable | `oauth2_refresh_key_version` + recifrado |
| 4. Claves OIDC válidas | Se recifra el mismo PEM; `kid` y material no cambian |
| 5. Migración interrumpida reanudable | Lotes idempotentes por fila |
| 6. No retirar la clave antigua antes de verificar | `keys verify` como puerta |
| 7. Errores no silenciados | `CryptoError` explícito |
| 8. Sin secretos en logs | Solo versiones y conteos; `Secret` redactado |
| 9. Operaciones auditadas | Eventos `crypto.master_key.*` |
| 10. Idempotencia | `WHERE key_version = $old` y salto de filas migradas |
| 11. Concurrencia controlada | Versión por fila + `SKIP LOCKED` + advisory lock |
| 12. Documentación | ADR + runbook + verificación |

### 7.5 Correcciones de implementabilidad (segunda pasada)

1. **`SecurityConfig` deriva `Default`.** Añadir `master_key_version: u16` sin más
   haría que el valor por defecto fuese `0` y que toda configuración existente
   (incluida `deploy/neoid.toml`, que no declara el campo) fallase la validación
   `>= 1`. Hay que usar `#[serde(default = "default_master_key_version")]` **y** un
   `impl Default for SecurityConfig` manual que devuelva `1`.
2. **Variables de entorno.** `ENVIRONMENT_VARIABLES`
   (`crates/neoid-core/src/config.rs:631-655`) y `apply_environment`
   (`:420-520`) son listas explícitas: hay que añadir `NEOID_MASTER_KEY_VERSION` y
   `NEOID_MASTER_KEY_PREVIOUS`. El sufijo `_FILE` funciona automáticamente si la
   variable base está en la lista. `Secret` deserializa desde cadena y una clave
   anterior vacía se trata como ausente.
3. **Versiones consecutivas.** El ring solo resuelve `activa` y `activa - 1`. La
   configuración valida `>= 1` y la coherencia con `master_key_previous`; el CLI
   comprueba contra la base que `nueva = max(key_version) + 1`. Un salto (1 → 3) deja
   las filas v1 sin clave y convierte la rotación en una pérdida de datos.
4. **`email.update()` y `COALESCE`.** La consulta actual conserva el ciphertext y el
   nonce existentes cuando el formulario no envía contraseña o refresh
   (`lib.rs:419-443`). La versión debe actualizarse **solo** cuando el ciphertext se
   reemplaza:
   `password_key_version = CASE WHEN EXCLUDED.password_ciphertext IS NOT NULL THEN $activa ELSE email_settings.password_key_version END`
   (y análogo para OAuth2). Etiquetar como v2 un ciphertext v1 retenido lo haría
   ilegible al retirar la clave anterior. `connect_oauth2` y
   `persist_refresh_token` deben escribir la versión activa.
5. **Restricciones de integridad.** En `email_settings`, añadir
   `CHECK ((password_ciphertext IS NULL) = (password_nonce IS NULL))` y el equivalente
   para OAuth2, más `CHECK (key_version >= 1)` en las cuatro columnas. Evita pares
   incompletos y versiones inválidas.
6. **Sin tabla de estado global.** Se decide **no** crear `crypto_state`: la versión
   por fila y la configuración son la única fuente de verdad. Una tabla de estado
   global duplicaría el dato y podría divergir. `keys verify` consulta los conteos
   directamente.
7. **Filas nulas de correo.** `email_settings` puede tener `password_ciphertext` o
   `oauth2_refresh_ciphertext` nulos (autenticación no configurada). El recifrado y
   la verificación deben omitir esos pares, no fallar.
8. **`keys verify` en OIDC.** Debe comprobar que la clave privada descifrada produce
   el `public_jwk` almacenado; hoy `decrypt_row` confía en el JSON de la BD
   (`keys.rs:223-243`).
9. **Arranque fail-fast.** Antes de servir, comprobar que ninguna fila usa una
   versión no resoluble. Es la única forma de que MFA y correo fallen al arrancar y
   no en el primer login.
10. **Recorte de secretos.** Unificar `new_master_key()` con la carga de
    configuración: ambos deben aplicar el mismo recorte (o ninguno). Añadir un test
    que compare la clave usada por el CLI y la cargada por `Config::load` desde el
    mismo fichero con salto de línea, espacio final y tabulador.

---

## 8. Plan de migración

### 8.1 Preparación

1. Backup verificado de PostgreSQL **y** de la master key actual, en ubicaciones
   separadas. El drill de restauración debe incluir un descifrado real de una fila
   por almacén (corrige F-16).
2. Confirmar la versión actual: `master_key_version = 1`, sin clave anterior.
3. Desplegar la versión del código con soporte de versionado (sin cambiar claves).
   Las filas existentes conservan `key_version = 1`.

### 8.2 Rotación

1. Generar la clave nueva (32 bytes aleatorios) y guardarla en el gestor de
   secretos **antes** de tocar nada. Guardar también la antigua hasta completar el
   rollback.
2. Configurar:
   - `NEOID_MASTER_KEY` = clave nueva;
   - `NEOID_MASTER_KEY_VERSION` = 2;
   - `NEOID_MASTER_KEY_PREVIOUS` = clave antigua.
   En Docker, montar `master_key_previous` y usar
   `NEOID_MASTER_KEY_PREVIOUS_FILE`; no dejar la clave en el entorno del proceso si
   se puede evitar (`main.rs:173`).
3. Reiniciar **todas** las instancias (rolling restart). El servidor escribe con la
   versión 2 y puede leer la 1 con la clave anterior.
4. Ejecutar `neoid-server keys reencrypt`. Migra `signing_keys` de forma atómica y
   `totp_factors`/`email_settings` por lotes. El comando usa la configuración, no
   `NEOID_MASTER_KEY_NEW`; el alias antiguo se elimina.
5. Ejecutar `neoid-server keys verify`. Debe devolver 0 filas en versión 1 y 0
   errores de descifrado, incluida la comprobación `public_jwk` ↔ clave privada.
6. Repetir la verificación tras un reinicio completo y tras un periodo de
   quiescencia, para detectar escrituras tardías de instancias antiguas.
7. Retirar `NEOID_MASTER_KEY_PREVIOUS`, reiniciar y volver a ejecutar `keys verify`
   (ahora sin clave anterior): debe seguir pasando.
8. Archivar la clave antigua según la política de retención; no destruirla hasta
   que expire el periodo de rollback acordado.

### 8.3 Orden recomendado

1. Rotar material de firma con `keys rotate` si procede (no cambia la master key).
2. Rotar la master key con el procedimiento anterior.
3. Verificar OIDC, MFA y correo antes de retirar la clave anterior.

---

## 9. Plan de rollback

| Momento | Acción | Seguridad |
|---|---|---|
| Antes de escribir | Revertir la configuración a la clave y versión anteriores | Total |
| Durante la migración, con filas mixtas | Mantener ambas claves y relanzar; no retirar la anterior | Total; las filas v1 y v2 se leen con el ring |
| Migración completa pero sin verificar | Ejecutar `keys verify`; corregir y relanzar | Total |
| Migración completa y verificada, antes de retirar la anterior | `keys reencrypt --target-version N-1` con ambas claves y volver la configuración a N-1 | Total |
| Migración completa y anterior ya retirada | No hay rollback criptográfico; solo corregir hacia delante o restaurar backup + clave antigua | Requiere backup |
| Clave nueva comprometida | Rotar a una versión N+1 usando la N como anterior; no reutilizar la comprometida | Total |
| Clave nueva perdida tras el commit | No hay recuperación de las claves de firma; MFA y correo siguen en la anterior si no se migraron | Parcial |

**Regla:** nunca revertir solo la configuración si ya existen filas en la versión
nueva. Hay que mantener ambas claves o ejecutar un recifrado inverso explícito.

---

## 10. Plan de pruebas

### 10.1 Pruebas obligatorias

| # | Caso | Capa | Resultado esperado |
|---|---|---|---|
| T-01 | Crear usuario, activar MFA y registrar TOTP; verificar código antes de rotar | BD/API | Login correcto, `amr={pwd,totp}` |
| T-02 | Guardar contraseña SMTP y refresh OAuth2 | BD | Ciphertext ≠ plano; descifrado exacto |
| T-03 | Crear claves de firma y emitir un token | BD/API | Token verificable por `kid` |
| T-04 | Ejecutar la rotación completa (v1→v2) | CLI/BD | 0 filas en v1; verificación OK |
| T-05 | Reiniciar y verificar TOTP + recovery code | BD/API | Ambos aceptados; sin reconfiguración |
| T-06 | Verificar correo tras la rotación | BD | Contraseña y refresh descifran exacto |
| T-07 | Verificar firma y JWKS tras la rotación | API | Mismo `kid`, token válido |
| T-08 | Interrumpir la migración a mitad y relanzar | CLI/BD | Reanuda; ninguna fila corrupta |
| T-09 | Rotación con clave anterior incorrecta | CLI | Aborta; 0 filas modificadas |
| T-10 | Rotación repetida | CLI | Idempotente; no reescribe filas ya migradas |
| T-11 | Concurrencia: escrituras durante la migración | BD | Ninguna fila queda en v1; lecturas OK |
| T-12 | Fila corrupta o nonce truncado | BD | Error explícito, sin panic, sin pérdida |
| T-13 | Regresión con datos preexistentes (v1) | BD | Migración desde una base ya poblada |
| T-14 | Retirar la clave anterior con filas v1 pendientes | CLI/API | Falla explícitamente (`MissingPreviousKey`) |
| T-15 | Rollback antes de migrar | CLI | Vuelve a v1 sin pérdida |

### 10.2 Pruebas adicionales recomendadas

- `keys rotate` promueve `next`, mantiene `retired` durante la ventana y expulsa
  fuera de ella.
- Firma/verificación real tras `keys rotate` y tras `keys reencrypt`.
- Correo con `resolved()` público o un helper de test que devuelva el secreto
  descifrado, para cubrir el round-trip exacto (hoy no se prueba).
- AEAD negativo: ciphertext alterado, AAD alterada, nonce de longitud incorrecta.
- Confirmación de enrollment con código inválido (F-03): debe devolver 401/422 y no
  crear `confirmed_at` ni recovery codes.
- Fallback de recovery tras fallo criptográfico (F-04): debe poder usarse si el
  secreto TOTP no descifra.
- Reinicio con `NEOID_MASTER_KEY_PREVIOUS` ausente y filas v1: error explícito.

### 10.3 Evidencia de ejecución en esta auditoría

Se ejecutaron únicamente tests unitarios sin base de datos:

| Comando | Resultado |
|---|---|
| `cargo test -p neoid-authn --lib` | 10 passed, 0 failed |
| `cargo test -p neoid-email --lib` | 7 passed, 0 failed |
| `cargo test -p neoid-oidc --lib` | 5 passed, 0 failed |

No se ejecutaron los tests `#[ignore]` que requieren PostgreSQL ni ninguna
migración. **No se afirma que la suite completa pase.**

---

## 11. Archivos afectados por la solución propuesta

### Código

- `crates/neoid-core/src/config.rs` — versión y clave anterior; validación.
- `crates/neoid-core/src/crypto.rs` (nuevo) — `MasterKeyRing` (material por
  versión) y `CryptoError`; cada módulo conserva su derivación por propósito.
- `crates/neoid-authn/src/mfa.rs` — versionado, errores, recovery alcanzable,
  confirmación de enrollment.
- `crates/neoid-email/src/lib.rs` — versionado, `Result`, sin fallback silencioso.
- `crates/neoid-oidc/src/server/keys.rs` — `key_version` en carga/creación/
  recifrado; validación de nonce.
- `crates/neoid-oidc/src/server/mod.rs` — errores de recarga y métricas.
- `crates/neoid-api/src/state.rs` — construcción con el key ring.
- `crates/neoid-server/src/main.rs` — CLI `keys reencrypt` y `keys verify`.
- `crates/neoid-audit/src/lib.rs` — nuevos eventos (si la taxonomía los valida).

### Migraciones

- `migrations/0022_master_key_versions.sql` — columnas `key_version` con
  `NOT NULL DEFAULT 1`, `CHECK (key_version >= 1)` y restricciones de pares
  ciphertext/nonce en `email_settings`. **Sin** tabla de estado global.
  Forward-only, sin cambios destructivos; las filas existentes quedan en v1.

### Configuración y despliegue

- `neoid.toml.example` — documentar `master_key_version` y
  `master_key_previous` (vacía en estado estable).
- `deploy/neoid.toml` — confirmar que la ausencia de los campos usa el default 1.
- `compose.yaml` — montar `NEOID_MASTER_KEY_PREVIOUS_FILE` y el secreto
  `master_key_previous`.
- `scripts/dev-secrets.sh` — generar `master_key_previous` solo bajo petición, sin
  cambiar los permisos actuales del directorio (0700) ni de los ficheros (0644,
  necesarios para el UID 65532).

### Documentación

- `docs/audits/master-key-rotation-audit.md` (este informe).
- `docs/adr/0018-master-key-versioning.md` (nuevo).
- `docs/adr/0017-key-rotation.md` — corregir alcance y afirmaciones.
- `docs/adr/0010-email-oauth2.md` — actualizar tras el recifrado.
- `docs/security/controls.md`, `docs/security/oidc-profile.md`,
  `docs/security/audit-events.md`, `docs/deployment.md`, `CHANGELOG.md`.

### Tests

- `crates/neoid-authn/tests/master_key_rotation.rs` (nuevo).
- `crates/neoid-email/tests/master_key_rotation.rs` (nuevo).
- `crates/neoid-oidc/src/server/keys.rs` (tests unitarios).
- `crates/neoid-api/tests/master_key_rotation.rs` (nuevo, extremo a extremo).
- `crates/neoid-api/tests/mfa_api.rs` — código inválido en confirmación.

---

## 12. Riesgos pendientes

1. **Pérdida de la master key.** El diseño no cambia el hecho de que perder la clave
   pierde MFA y credenciales de correo. Se necesita escrow/backup separado y un
   drill de descifrado.
2. **Clave débil o mal tecleada.** La validación de longitud no garantiza entropía.
   Se recomienda generar 32 bytes aleatorios y verificar una huella operativa sin
   almacenar material.
3. **Cambio de KDF/AAD.** El diseño mantiene la derivación actual para no romper
   datos. Migrar a HKDF y ligar AAD a la fila es una mejora posterior que requiere
   una nueva versión de formato.
4. **Volumen futuro.** Si el número de filas crece, A+C sigue siendo viable por
   lotes; B (KEK/DEK) sería preferible para rotaciones frecuentes.
5. **Ventana de doble clave.** Mientras `master_key_previous` esté configurada, el
   proceso puede descifrar datos antiguos. Debe retirarse tras `keys verify` y
   quedar registrado en el runbook.
6. **Instancias descoordinadas.** Un rolling restart mal secuenciado puede dejar
   instancias con la clave anterior. El versionado permite leer, pero conviene
   exponer una métrica de versión activa por instancia.
7. **Defectos colaterales de MFA (F-03, F-04).** Deben corregirse antes o junto con
   la rotación; de lo contrario, la recuperación sigue siendo frágil.
8. **Clave nueva incorrecta.** El round-trip cifrar/descifrar solo demuestra que la
   clave es usable, no que sea la que el operador quería. Hay que guardarla en el
   gestor de secretos antes de ejecutar y, opcionalmente, mostrar una huella
   (HMAC con una etiqueta pública) para comparación humana. No se almacena la huella
   en la base de datos.
9. **Errores de configuración del nuevo esquema.** El default `0` de
   `SecurityConfig`, un salto de versión o una variable fuera de
   `ENVIRONMENT_VARIABLES` pueden convertir una rotación correcta en un fallo de
   arranque. Los tests de PR-2 deben cubrir los tres casos.
10. **Descoordinación entre instancias.** Una instancia antigua puede seguir
    escribiendo v1 después de la migración. Hay que completar el rolling restart y
    repetir `keys verify` tras un periodo de quiescencia; una métrica de versión
    activa por instancia ayuda a detectarlo.

---

## 13. Conclusión

**La rotación actual de la master key no es segura.** Es correcta y atómica para
`signing_keys`, pero el comando se presenta como una rotación global cuando solo
cubre un tercio de los datos cifrados. Ejecutarla y cambiar la clave deja MFA y
correo inoperativos de forma confirmada, con errores que no permiten diagnosticar la
causa y sin una vía de recuperación administrativa.

La hipótesis inicial queda **confirmada** en lo esencial:

- **MFA:** confirmado; bloqueo total.
- **Correo:** confirmado; credenciales inaccesibles.
- **Claves de firma OIDC:** descartado; el recifrado existe y es atómico.

La solución recomendada es un recifrado completo por lotes con versión de clave por
fila y lectura dual (A+C), sin introducir una jerarquía KEK/DEK todavía. Es la opción
con menor complejidad criptográfica que cumple los doce requisitos de disponibilidad,
reanudación, verificación y auditoría.

---

## 14. Plan de implementación por PRs

| PR | Alcance | ¿Migración? | Criterios de aceptación |
|---|---|---|---|
| **PR-0** | Este informe | No | Documento revisado y aprobado; sin cambios de código |
| **PR-1** | `fix(authn)`: rechazar código inválido en `confirm_enrollment`; permitir recovery si el TOTP no descifra | No | Código inválido → 401/422, sin `confirmed_at` ni recovery codes; recovery funciona ante fallo de descifrado; tests negativos |
| **PR-2** | `feat(core)`: `MasterKeyRing`, `CryptoError`, `master_key_version` y `master_key_previous`; validación y redacción | No | Configs existentes cargan con versión 1 (default manual, no 0); variables añadidas a `ENVIRONMENT_VARIABLES` y `apply_environment`; coherencia versión/clave anterior; `previous == current` rechazado; producción exige ≥32 bytes en ambas; mismo recorte `_FILE` que el CLI; `Debug` redacta; tests |
| **PR-3** | `feat(db)`: migración `0022` con `key_version` en las cuatro columnas | **Sí** | Aplica sobre base vacía y poblada; filas existentes quedan en 1; `CHECK (key_version >= 1)` y pares ciphertext/nonce; sin tabla de estado global; sin pérdida; test de migración |
| **PR-4** | `refactor(email)`: cifrado/descifrado versionado y errores explícitos; eliminar `unwrap_or_default` | No | Round-trip exacto v1/v2; la versión solo cambia cuando cambia el ciphertext (no etiquetar v1 como v2); pares nulos omitidos; clave incorrecta → error explícito; sin fallback silencioso; tests |
| **PR-5** | `refactor(authn)`: secreto TOTP versionado; error operativo distinto de `InvalidCode` | No | TOTP y recovery funcionan tras rotación; error criptográfico no incrementa throttle; tests |
| **PR-6** | `refactor(oidc)`: `key_version` en carga/creación/recifrado; validación de nonce | No | Claves v1 cargan; recifrado a v2; clave antigua rechazada; firma/verificación con el mismo `kid`; tests unitarios |
| **PR-7** | `feat(server)`: `keys reencrypt` para los tres almacenes y `keys verify`; auditoría y códigos de salida | No | Migración completa; OIDC atómico y MFA/correo por lotes; interrupción reanudable; repetida idempotente; `old == new` y versión no consecutiva contra la BD rechazados; clave incorrecta aborta sin escrituras; `--target-version` para rollback (activa o anterior); verificación omite nulos, comprueba `public_jwk` y falla si queda v1; arranque fail-fast; auditoría con metadata; sin secretos en logs |
| **PR-8** | `test/docs`: suite extremo a extremo, runbook, ADR-0018 y correcciones documentales | No | Matriz T-01…T-15 en CI; documentación coherente; CHANGELOG actualizado |
| **PR-9** (opcional) | `security`: AAD ligado a fila e HKDF con versión de formato | No (nueva versión) | Criptogramas v3; migración; tests negativos de sustitución; sin regresión |

### Dependencias entre PRs

`PR-1` es independiente y urgente. `PR-2` y `PR-3` son la base de `PR-4`, `PR-5` y
`PR-6`. `PR-7` depende de los tres recifrados. `PR-8` cierra la implantación.
`PR-9` puede posponerse a M7/M8.

### Orden de merge sugerido

1. PR-1 (seguridad MFA).
2. PR-2 + PR-3 (infraestructura de versionado).
3. PR-4, PR-5, PR-6 (almacenes).
4. PR-7 (CLI y verificación).
5. PR-8 (pruebas y documentación).
6. PR-9 (endurecimiento posterior).

---

## 15. Revisión de la segunda pasada

### 15.1 Alcance de la revisión

- Relectura completa del informe y contraste de cada referencia `archivo:línea`.
- Búsqueda global de `master_key`, `AES-GCM`, `cipher`, `nonce`, `encrypt`,
  `decrypt`, `HKDF`, `Argon2` y `ciphertext` en todo el repositorio, incluidos
  `migrations/`, `deploy/`, `scripts/`, `web/` y documentación.
- Revisión de la implementabilidad del plan: carga de configuración, lista de
  variables de entorno, defaults de `serde`, migraciones, API de auditoría,
  restricciones SQL, contrato del CLI y secretos de Compose.
- Ejecución de los tests unitarios seguros sin base de datos.

### 15.2 Afirmaciones verificadas

| Afirmación | Evidencia | Resultado |
|---|---|---|
| `keys reencrypt` solo recifra `signing_keys` | `main.rs:147-161`, `keys.rs:139-141` | CONFIRMADO |
| MFA deriva su clave de la master key y no tiene recifrado | `mfa.rs:124-130`, `:250`, `:531`; grep sin otras escrituras | CONFIRMADO |
| Correo deriva `SHA256(mk)` y silencia el fallo | `lib.rs:322-346`, `:535-546` | CONFIRMADO |
| Los recovery codes son hashes y sobreviven, pero son inalcanzables | `mfa.rs:487`, `:503-519`, `:657-668` | CONFIRMADO |
| `confirm_enrollment` no comprueba `None` | `mfa.rs:304-313`; API solo valida no vacío (`api/mfa.rs:145`) | CONFIRMADO |
| El recifrado OIDC es atómico y fail-closed | `keys.rs:137-165` | CONFIRMADO |
| Solo hay cuatro campos cifrados dependientes de la MK | migraciones `0010`, `0011`, `0013`, `0020`; grep global | CONFIRMADO |
| No hay otros datos cifrados con la MK | búsqueda global; el resto es Argon2id/SHA-256 | CONFIRMADO |
| `SecurityConfig` derivaría `master_key_version = 0` | `config.rs:118-130` (`derive(Default)`) | CONFIRMADO (trampa del plan) |
| `record_allowed` descarta metadata | `neoid-audit/src/lib.rs:118-136` | CONFIRMADO (trampa del plan) |
| El CLI recorta la clave nueva distinto que la configuración | `main.rs:167-177` vs `config.rs:679-687` | CONFIRMADO (F-21) |
| La documentación de controles no refleja el código | `controls.md:142-146,152`, `threat-model.md:61` | CONFIRMADO (F-22) |

### 15.3 Correcciones aplicadas al informe

- Añadido **F-21** (recorte inconsistente de la clave nueva).
- Añadidos **F-22** (controles documentados no implementados) y **F-23**
  (metadata de auditoría descartada).
- Añadida la sección **7.5** con las trampas de implementabilidad: default de
  `SecurityConfig`, lista de variables de entorno, versiones consecutivas,
  `COALESCE` de versiones en correo, restricciones SQL, filas nulas, `public_jwk`,
  arranque fail-fast y recorte de secretos.
- Decidido **no** introducir `crypto_state` ni cabecera de sobre en la primera
  iteración; la versión por fila y la configuración son la fuente de verdad.
- Decidido mantener la derivación en cada módulo; `MasterKeyRing` solo resuelve
  material por versión.
- Actualizados los criterios de aceptación de PR-2, PR-3, PR-4 y PR-7.

### 15.4 Observaciones menores no bloqueantes

- `rotate_keys` sobre una tabla vacía crea una clave `current`, la retira
  inmediatamente y crea otra `current` (`keys.rs:99-126`). No rompe nada, pero
  ensucia el histórico; conviene crear una sola clave cuando no hay ninguna.
- `reencrypt_keys` recifra también claves `retired` fuera de la ventana de
  verificación (`keys.rs:139-141`). Si una de ellas está corrupta, bloquea toda la
  rotación. El PR-7 debe reportarlas y permitir omitirlas.
- Ambos comandos auditan después del commit (`main.rs:140-143,156-159`). Si la
  auditoría falla, los datos ya están migrados pero el operador ve un error; el
  mensaje debe distinguir «datos migrados, auditoría fallida» de «rotación fallida».
- `Secret(String)` no se borra de memoria (`config.rs:32-64`); es deuda de
  endurecimiento, no un requisito de esta rotación.

### 15.5 Evidencia de ejecución

| Comprobación | Resultado |
|---|---|
| `cargo test -p neoid-authn --lib` | 10 passed, 0 failed |
| `cargo test -p neoid-email --lib` | 7 passed, 0 failed |
| `cargo test -p neoid-oidc --lib` | 5 passed, 0 failed |
| `git status --short` | Solo `docs/audits/` sin seguimiento; ningún cambio de código |

No se ejecutaron tests `#[ignore]` con PostgreSQL, migraciones ni comandos de
rotación. La reproducción dinámica de F-03 y del panic por nonce truncado queda
pendiente de la fase de implementación; la evidencia actual es estática y suficiente
para el diseño.

### 15.6 Conclusión de la revisión

El informe es consistente con el código. Las correcciones de esta segunda pasada no
cambian el veredicto: **la rotación actual no es segura como rotación global**. Sí
mejoran la precisión del plan y evitan que la implementación introduzca nuevos fallos
(el default `0` de configuración, el etiquetado incorrecto de versiones en correo, la
metadata de auditoría o el recorte distinto de la clave nueva).

---

## 16. Estado de implementación

La corrección se integró en la pila de PR #136–#139. La rama histórica
`fix/master-key-rotation` ya no es la referencia: el código vive en
`pr/01-backend-security` (PR #136) y se propaga a #137 (web), #138
(documentación) y #139 (auditoría). Los commits de la ronda de remediación se
detallan en [pr-136-139-remediation.md](pr-136-139-remediation.md) y en
[mfa-tenant-switch-remediation.md](mfa-tenant-switch-remediation.md).

### 16.1 Hallazgos corregidos

| Hallazgo | Estado | Evidencia |
|---|---|---|
| F-01 MFA inaccesible tras rotar | Corregido | `key_version` + `prev`; `reencrypt_totp_secrets`; test `rotation_preserves_totp_and_recovery_codes` |
| F-02 Correo inaccesible tras rotar | Corregido | `reencrypt_credentials`; versión por campo; `verify_credentials`; test `rotation_preserves_smtp_and_oauth2_credentials` |
| F-03 Enrollment acepta código inválido | Corregido | `mfa.rs` comprueba `Some(step)` y devuelve `InvalidCode` |
| F-04 Recovery inalcanzable | Corregido | `verify_identity_code_in` prueba recovery ante `MfaError::Crypto` |
| F-05 Sin recuperación administrativa | Corregido | `DELETE /v1/admin/users/{id}/mfa`, `AuthnService::reset_mfa`, botón en la consola; tests de servicio y HTTP |
| F-06 Sin versión ni lectura dual | Corregido | Migraciones `0022`/`0023`; `MasterKeyRing`; `key_version` y `crypto_version` por fila |
| F-07 Errores silenciados | Corregido | `EmailSettingsError`, `MfaError::Crypto`, logs sin secretos |
| F-08 Sin verificación post-commit | Corregido | `keys verify`; prueba `--target-version` y clave anterior incorrecta |
| F-09 AAD no liga la fila | Corregido | Formato v2: `factor_id ‖ identity_id`, `kid` y etiqueta de columna; tests de sustitución |
| F-10 KDF ad hoc | Corregido | Formato v2 con HKDF-SHA-256 e `info` por propósito |
| F-11 Nonce sin validar | Corregido | `decrypt_value` valida 12 bytes en MFA, correo y OIDC |
| F-12 Concurrencia | Corregido | Lotes `FOR UPDATE SKIP LOCKED`, `WHERE key_version = $old`, locking OIDC |
| F-13 Documentación contradictoria | Corregido | ADR-0017, ADR-0018, controles, despliegue, threat model, audit-events y CHANGELOG |
| F-14 Evento de auditoría ambiguo | Corregido | Eventos `crypto.master_key.*` con metadata; `oidc.keys.rotated` solo para material |
| F-15 Clave nueva sin validar | Corregido | El CLI usa la configuración validada por `Config::validate` |
| F-16 Drill sin descifrado | Corregido (opt-in) | `NEOID_RESTORE_VERIFY=1` ejecuta `keys verify` sobre la base restaurada |
| F-19 Permisos documentados | Corregido | `controls.md` explica 0700/0644 y el UID 65532 |
| F-20 `zeroize` | Corregido | `Secret` borra su buffer al destruirse y las claves derivadas usan `Zeroizing` |
| F-21 Recorte inconsistente | Corregido | Se eliminó `new_master_key`; el CLI lee la configuración |
| F-22 Controles documentados | Corregido | Envelope, ventana JWKS, `zeroize` y backup actualizados |
| F-23 Metadata de auditoría | Corregido | `record_allowed_with_metadata` |
| F-17 Retención de secretos | Corregido | `cleanup` purga factores TOTP desactivados y claves retiradas con más de 30 días |
| F-18 `mfa_required` | Corregido en la remediación de #136 | `EffectivePolicy` solo cubría el login; ahora `tenant_mfa_requirement` y `enforce_tenant_mfa` reevalúan la organización de cada operación, el cambio de organización y OIDC. Ver `mfa-tenant-switch-remediation.md` |

### 16.2 Pruebas ejecutadas (ronda de implementación original)

Los conteos siguientes son los de la ronda que introdujo la rotación; la
evidencia vigente de la pila de PR está en 16.5.

| Comando | Resultado |
|---|---|
| `cargo test -p neoid-core --lib` | 25 passed |
| `cargo test -p neoid-authn --lib` | 12 passed |
| `cargo test -p neoid-email --lib` | 9 passed |
| `cargo test -p neoid-oidc --lib` | 7 passed |
| `cargo test -p neoid-authn --test mfa_db -- --ignored` | 9 passed |
| `cargo test -p neoid-authn --test master_key_rotation -- --ignored` | 1 passed |
| `cargo test -p neoid-email --test email_settings_db -- --ignored` | 1 passed |
| `cargo test -p neoid-email --test master_key_rotation -- --ignored` | 1 passed |
| `cargo test -p neoid-authn --lib reencrypt_upgrades_legacy... -- --ignored` | 1 passed |
| `cargo test -p neoid-email --lib reencrypt_upgrades_legacy... -- --ignored` | 1 passed |
| `cargo test -p neoid-oidc --lib reencrypt_upgrades_legacy... -- --ignored` | 1 passed |
| `cargo test -p neoid-api --test oidc_api -- --ignored` | 1 passed |
| `cargo test -p neoid-api --test mfa_api -- --ignored` | 6 passed |
| `tsc -p web/tsconfig.json --noEmit` | OK |
| `node --test web/test/**/*.test.mjs` | 8 passed |
| `VITE_API_MODE=http VITE_BASE=/app/ vite build` | OK |

Además se validó el CLI sobre una base desechable: `migrate`, `keys rotate`,
`keys reencrypt` v1→v2, `keys verify`, `keys reencrypt --target-version 1` y
`keys verify`. Una clave anterior incorrecta aborta con código 1 y la verificación
posterior con la clave correcta sigue pasando.

También se validó el arranque fail-fast: con filas v1 y configuración v2 sin
`master_key_previous`, `serve` aborta con
`previous master key is not configured`; con la clave anterior configurada, arranca
y sirve. La comprobación recorre las cuatro columnas versionadas antes de abrir el
puerto y `keys reencrypt` la ejecuta antes de escribir.

### 16.3 Desviaciones respecto al plan

- Se eliminó `NEOID_MASTER_KEY_NEW[_FILE]` en lugar de mantenerlo una release; el
  CHANGELOG lo marca como cambio incompatible.
- No se creó `crypto_state`: la versión por fila y la configuración son la fuente
  de verdad.
- No se introdujo cabecera de sobre: el formato se versiona con `crypto_version`
  por fila, lo que permite HKDF y AAD ligado a fila sin reescribir el envelope.
- Se añadió una variante de recifrado/verificación acotada a una identidad para
  pruebas y reparaciones puntuales.

### 16.4 Pendiente

Sin pendientes del plan de auditoría. Quedan como evolución fuera de alcance el
KMS/escrow externo, claves por tenant y la revisión periódica de la política de
retención.

### 16.5 Evidencia de la pila actual

- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets
  --all-features -- -D warnings`, `cargo test --workspace --all-features` y
  `cargo xtask check-arch`: correctos en `pr/04-audit` (hereda el backend de
  `pr/01-backend-security`).
- Suite de integración de 7 paquetes contra PostgreSQL 17 migrado: correcta.
- `audit verify` tras la suite: cadena válida.
- `serve` descifra una muestra de TOTP, las credenciales de correo y las claves
  de firma antes de abrir el puerto; si la master key configurada no puede
  leerlas, el arranque falla.
- `keys verify` sigue siendo la verificación completa de los tres almacenes y
  la puerta para retirar `NEOID_MASTER_KEY_PREVIOUS`.

---

## 17. Remediación posterior (PR #136–#139)

La revisión de las PR y la segunda ronda de seguridad se documentan en
[pr-136-139-remediation.md](pr-136-139-remediation.md). Incluye NEOID-009 a
NEOID-012, la causa raíz del fallo de cadena de auditoría y el estado final de
cada hallazgo.
