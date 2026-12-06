# Controles de seguridad

Parámetros exigibles en la implementación. Un cambio aquí requiere ADR y revisión de seguridad.

## Contraseñas

| Control | Valor |
|---|---|
| Algoritmo | Argon2id |
| Parámetros base | `m=19456 KiB`, `t=2`, `p=1` (OWASP) |
| Calibración | 50–100 ms en hardware de referencia |
| Almacenamiento | PHC string en `password_credentials` |
| Rehash | Transparente al iniciar sesión si cambian parámetros |
| Longitud mínima | 12 caracteres (configurable por organización, nunca menos de 10; se aplica la política más estricta de las membresías activas) |
| Longitud máxima | 128 caracteres |
| Lista de denegadas | Contraseñas comunes y datos del usuario |
| Comparación | Constante, con hash dummy para usuarios inexistentes |
| Enumeración | Mensaje y tiempo equivalentes |

## Sesiones

| Control | Valor |
|---|---|
| Token | 256 bits aleatorios, codificado base64url |
| Almacenamiento | SHA-256 del token; nunca el token en claro |
| Cookie | `__Host-neoid_session`: `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, sin `Domain` |
| Desarrollo | Nombre alternativo con `Secure=false` explícito |
| Idle | 30 min por defecto |
| Absoluta | 12 h por defecto |
| Organización | Configurable dentro de límites; se aplica la política más estricta de las membresías activas |
| Rotación | En login, step-up, cambio de organización y elevación |
| Revocación | Individual, por identidad y global |
| Step-up | ≤5 min para operaciones sensibles |

## MFA

| Control | Valor |
|---|---|
| Algoritmo | TOTP RFC 6238 |
| Periodo / dígitos | 30 s / 6 |
| Ventana | ±1 paso |
| Secreto | AES-256-GCM; v2 con HKDF-SHA-256 y AAD=`factor_id ‖ identity_id` |
| Replay | Rechazo si `step <= last_used_step` |
| Redirección post-login | `safeContinue` exige mismo origen, protocolo http/https y path absoluto normalizado; rechaza `\`, controles, `%5C`, `%09`, `..`, esquemas, usuario/clave |
| Superficie HTTP | Cabeceras HSTS/CSP/nosniff/Referrer/Permissions/Frame, cuerpo máximo 2 MiB y límite compartido por IP/ruta en OAuth con 429 y `Retry-After` |
| Logs y exportación | El path de invitación se registra como `/v1/invitations/{token}`; `X-Request-Id` se genera en servidor; CSV prefija `=`, `+`, `-`, `@`, tabulador y retorno |
| Invitaciones | Cuota por organización/actor contada e insertada en la misma transacción con advisory lock; aceptar solo reactiva `invited`, nunca `suspended`/`removed` |
| Verificación de email | Reenvío público con throttle por email/IP, inserción atómica de un solo token por ventana y envío SMTP en `spawn_blocking`; respuesta 202 uniforme |
| Reset de contraseña | Una nueva solicitud marca como usados los tokens anteriores; solo el más reciente puede consumirse |
| Recovery codes | 10 códigos de 128 bits, hash SHA-256, un solo uso |
| Challenge de login | 5 min, un solo uso, máximo 5 intentos |
| Step-up | 5 min, rota el token de sesión |
| Intentos | Rate limit y bloqueo temporal por cuenta/IP; login MFA cuenta fallos entre challenges. Login, reautenticación, challenges MFA/step-up y solicitudes de reset cuentan por identidad y dirección, con advisory locks y contabilización en la misma transacción; la reautenticación añade un contador global por identidad. Una ráfaga concurrente no supera el umbral de cuenta ni el de IP |
| Inscripción | Iniciar y confirmar TOTP exige la contraseña actual sin normalizarla (espacios incluidos); una cookie robada por sí sola no basta para registrar un factor |
| Desactivación | Requiere contraseña y step-up; desactiva el factor, borra recovery codes/challenges y revoca todas las sesiones en la misma transacción |
| Administradores de plataforma | MFA obligatorio para `platform_admins` y para roles de plataforma con permisos `platform.*` (`platform_auditor`). Un administrador sin factor queda limitado a inscripción, sesión y logout; con factor y `aal=1`, a step-up, sesión y logout. La puerta se evalúa en cada petición, también para sesiones creadas antes de la política, y se aplica a OIDC (`authorize`, canje, refresh y UserInfo), cambio de organización y guard de permisos |
| Break-glass de administrador | `neoid-server admin reset-mfa <identity>` desactiva el factor, borra recovery codes y challenges, revoca todas las sesiones y audita `admin.user.mfa.reset` con `operator=cli`, host, entorno, motivo, `operation_id` y resultado en una sola transacción. Requiere acceso al host y a la configuración de la master key. No cambia la contraseña: si se sospecha compromiso, cámbiala y revisa las sesiones |
| Usuarios no administradores | MFA es opcional salvo que una organización active `mfa_required`. Desactivar MFA exige contraseña y step-up, elimina el factor, recovery codes y challenges, y revoca todas las sesiones en la misma transacción |
| Política de organización | `mfa_required` se evalúa contra la organización de cada operación, no solo en el login. Sin factor, la sesión queda limitada a inscripción, estado y logout; con factor y `aal=1`, a step-up, cambio de organización, estado y logout |
| Ciclo de vida admin | Suspender o eliminar un usuario retira `platform_admins` y roles de plataforma; el último administrador no puede revocarse. Mover una membresía con roles/grupos devuelve 409, revoca sesiones y audita origen/destino |
| Step-up UI | La consola caduca el step-up a los 5 min y lo resincroniza; 401 vuelve a login, 429 muestra espera y 500 no se presenta como credenciales incorrectas |
| Asignación de roles UI | La consola compara contra la instantánea original, llama a assign/unassign y recarga desde el servidor; no muestra éxito sin llamada real |
| Último owner | La comprobación de último owner y la mutación se ejecutan en la misma transacción con `organizations FOR UPDATE`; el recuento exige membresía e identidad activas |
| Step-up de tenant | Toda mutación de tenant bajo `guard(...)` exige step-up ≤5 min si la identidad tiene factor; las lecturas no lo exigen |
| Namespaces de aplicación | El slug no puede ser `platform`, `org`, `neoid`, `openid`, `profile`, `email`, `offline_access` ni una categoría existente; las claves de permiso deben ser nuevas y llevar el prefijo del slug |
| Puerta de sesión | `ensure_enrollment` se aplica en `CurrentSession`, `TenantScope`, permisos, OIDC y handlers con token directo; `TenantScope` y el guard de permisos llaman además a `enforce_tenant_mfa` con la organización del path; OIDC la aplica a la organización que el flujo resuelve. `enforce_admin_mfa` añade la política global de platform admins |
| OIDC | La organización se resuelve igual en la puerta y en la emisión (slug, organización activa o membresía única). El consentimiento y el canje/refresh vuelven a comprobar membresía y `mfa_required`; nunca se emite `aal1` para un tenant que exige segundo factor. La rotación de refresh reclama el token con un `UPDATE` condicional, aplica una gracia de 2 s a reintentos concurrentes, revoca solo la familia del canje si falla la emisión (en refresh revoca familia y sesión) y revalida la sesión antes de responder; `auth_time` procede de `sessions.last_authenticated_at`. La emisión de tokens y código, el consentimiento, el login/MFA y los cambios de contraseña/estado fallan cerrados si no pueden auditarse |
| Cambio de organización | El destino se evalúa en dominio antes de rotar. Sin factor se crea una sesión de inscripción; con factor y `aal<2` se responde `step-up required` y no se cambia el tenant. La rotación es transaccional y no amplía la caducidad ni los límites |
| Step-up | Se aplica y rota el token en un único compare-and-swap sobre el token presentado; una rotación concurrente no hereda la elevación |
| Login y cambio de contraseña | El login verifica la contraseña y crea el challenge o la sesión en una transacción con bloqueo compartido de identidad; `change_password` usa el mismo bloqueo (`FOR UPDATE`), verifica el hash dentro de la transacción y revoca sesiones. Un login en vuelo no sobrevive al cambio |
| Redirección post-login | `safeContinue` exige mismo origen, protocolo http/https y path absoluto normalizado; rechaza `\`, controles, `%5C`, `%09`, `..`, esquemas, usuario/clave |
| Superficie HTTP | Cabeceras HSTS/CSP/nosniff/Referrer/Permissions/Frame, cuerpo máximo 2 MiB y límite compartido por IP/ruta en OAuth con 429 y `Retry-After` |
| Logs y exportación | El path de invitación se registra como `/v1/invitations/{token}`; `X-Request-Id` se genera en servidor; CSV prefija `=`, `+`, `-`, `@`, tabulador y retorno |
| Invitaciones | Cuota por organización/actor contada e insertada en la misma transacción con advisory lock; aceptar solo reactiva `invited`, nunca `suspended`/`removed` |
| Verificación de email | Reenvío público con throttle por email/IP, inserción atómica de un solo token por ventana y envío SMTP en `spawn_blocking`; respuesta 202 uniforme |
| Reset de contraseña | Una nueva solicitud marca como usados los tokens anteriores; solo el más reciente puede consumirse |
| Recovery codes | Se regeneran desde la cuenta con step-up fresco; el step-up se consume en la misma transacción y los códigos anteriores dejan de valer |
| Identidad activa | `validate` y `verify_mfa` exigen `identities.status='active'`, también con challenges pendientes |
| Reset administrativo | Factor, recovery codes, challenges, sesiones y evento de auditoría en una sola transacción |
| Fallo criptográfico | Se intentan los recovery codes y no consume intentos de throttle |

## Passkeys (WebAuthn)

| Control | Valor |
|---|---|
| Librería | `webauthn-rs 0.6.2` (MPL-2.0), solo `danger-allow-state-serialisation` |
| RP ID / origen | Configurables con `NEOID_WEBAUTHN_RP_ID` y `NEOID_WEBAUTHN_RP_ORIGIN`; sin ambos, WebAuthn queda deshabilitado |
| IP como RP ID | Rechazada: el origen debe usar un dominio DNS; en producción exige HTTPS |
| User verification | `required` en registro y autenticación; se comprueba `user_verified()` en el resultado |
| Challenge | Estado serializado en `webauthn_challenges`, solo en servidor; 5 min, un solo uso y máximo 5 intentos |
| Segundo factor | La autenticación consume el mismo `mfa_challenges` que TOTP; sesión con `amr = pwd + webauthn` y `aal = 2` |
| Login | La passkey es la opción principal cuando existe; el OTP queda como alternativa |
| Step-up | `webauthn_challenges.kind = step_up`, 5 min, un solo uso, 5 intentos y throttle compartido con TOTP; eleva y rota el token |
| Alta y gestión | Requieren contraseña actual; si existe TOTP, también step-up fresco |
| Reset administrativo / break-glass | Eliminan también las passkeys y sus challenges |
| Auditoría | `auth.webauthn.enrolled`, `auth.webauthn.updated`, `auth.webauthn.removed`, `auth.webauthn.verified`, `auth.webauthn.failed` |
| Passwordless | Fuera del MVP; no se activan credenciales residentes ni login descubrible |

## Recuperación
- Token de 256 bits, hash en BD, un solo uso, 30 min.
- Enlaces con el token en el fragmento (`#`), nunca en query string.
- Respuesta genérica siempre, exista o no la cuenta.
- Revocación de todas las sesiones al completar.
- Notificación al email primario y evento de auditoría.
- Sin preguntas de seguridad.

## Auditoría

- `audit_events` es append-only para `neoid_app`: solo `INSERT` y `SELECT`.
- La cadena de hashes y su verificación llegan en M7.
- La retención de auditoría no se purga automáticamente en 0.x; la define el operador.

## Fuerza bruta

| Control | Valor |
|---|---|
| Clave | Hash de identificador normalizado y de IP |
| Ventana | 15 min deslizante |
| Backoff | 1 s, 2 s, 4 s… máximo 30 s |
| Bloqueo | Tras 10 fallos en 15 min, 15 min |
| Alcance | Login, MFA, recuperación e invitaciones |
| Respuesta | 429 con `Retry-After`, sin revelar existencia |

A escala multi-instancia, los contadores viven en PostgreSQL (`throttle_entries`), con claves hash de cuenta e IP. No se usa Redis en 0.x.

## Correo saliente

- SMTP exige TLS en producción; `tls=false` se rechaza al guardar la configuración.

## Auditoría

- Taxonomía y reglas de emisión en [audit-events.md](audit-events.md).
- Toda acción sensible emite un evento con actor, organización, recurso, resultado y `request_id`.
- `audit_events` es append-only; ni siquiera los administradores pueden modificarlo desde la aplicación. Los identificadores de actor y organización son referencias históricas sin FK mutable: borrar la entidad no altera el evento ni rompe la cadena.
- La cadena SHA-256 se verifica con `neoid-server audit verify`; una manipulación, borrado o reordenación hace fallar el comando.
- La consulta usa `org.audit.read` o `platform.audit.read`, con filtros, cursor y exportación JSONL/CSV limitada y auditada.

## Claves de firma

- RS256 con `kid`; claves privadas cifradas con AES-256-GCM, HKDF-SHA-256 y AAD=`kid` en el formato v2.
- Estados `next`, `current` y `retired`.
- JWKS publica `current`, `next` y las retiradas durante 1 día; la verificación es por `kid`.
- Rotación de material sin downtime con `keys rotate`.
- Rotación de master key versionada: cada fila guarda `key_version`, `keys reencrypt` recifra firma, TOTP y correo, y `keys verify` comprueba que no queda ninguna fila antigua. Ver [ADR-0018](../adr/0018-master-key-versioning.md).

## Tokens OAuth
| Token | Formato | TTL | Revocación |
|---|---|---|---|
| Access | JWT RS256 `at+jwt` | 10 min | Denylist `jti` |
| ID | JWT RS256 | 10 min | No aplica; vida corta |
| Refresh | Opaco 256 bits | 30 días | Familia completa |
| Code | Opaco 256 bits | 60 s | Un solo uso |

- `aud` obligatorio y validado por el recurso; en este perfil coincide con el `client_id` de la aplicación.
- `jti` único en access tokens.
- Rotación de refresh en cada uso; reutilización revoca la familia, la sesión y el acceso derivado.
- Tokens nunca en URLs, logs ni referrer.

## Clientes OAuth

- Secretos de 256 bits, mostrados una vez, hash SHA-256 y comparación constante.
- Clientes públicos sin secreto y PKCE obligatorio.
- PKCE S256 obligatorio para todos los clientes.
- Redirect URIs exactas, HTTPS salvo loopback, sin fragmentos ni comodines.
- Sin registro dinámico de clientes.

## Cookies y CSRF

- `SameSite=Lax` en sesión; `Strict` donde no rompa el flujo.
- Doble envío de token CSRF en mutaciones de consola.
- Validación de `Origin` y `Sec-Fetch-Site`.
- Sin mutaciones por `GET`.
- `Content-Type: application/json` obligatorio en APIs de gestión.

## Cabeceras

```text
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: camera=(), microphone=(), geolocation=()
Cache-Control: no-store  (login, token, userinfo, consentimiento; `/avatars/*` es público y cacheable)
```

Sin `unsafe-inline` ni `unsafe-eval`. Si se necesita un nonce, se genera por respuesta.

## Imágenes de perfil

- Solo se aceptan PNG, JPEG o WebP verificados por sus magic bytes; SVG y HTML
  se rechazan porque serían documentos activos.
- Máximo 2 MiB (`NEOID_AVATAR_MAX_BYTES`) y límite global de cuerpo de 2 MiB.
- Los bytes viven en `NEOID_AVATAR_DIRECTORY`, fuera de PostgreSQL, con un
  nombre aleatorio de 128 bits que se regenera en cada subida.
- `GET /avatars/{token}` es público y cacheable (`public, max-age=31536000,
  immutable`) con `X-Content-Type-Options: nosniff` y
  `Cross-Origin-Resource-Policy: cross-origin` para que cualquier aplicación
  pueda incrustarlo. El token se comprueba contra la base de datos: al sustituir
  o borrar la imagen, la URL anterior devuelve 404 aunque quede un fichero
  huérfano.
- La subida y el borrado exigen sesión y pasan por la puerta de MFA de
  plataforma; se auditan como `identity.avatar.updated` y
  `identity.avatar.removed`.

## Claves de firma

- RS256 2048 bits; `kid` en todas las cabeceras.
- Estados `next`, `current`, `retired`.
- JWKS publica `current` y `next`.
- Rotación sin downtime; retirada tras el mayor TTL + skew (5 min).
- Clave privada cifrada con `NEOID_MASTER_KEY` (32 bytes).
- Master key desde fichero o Docker secret; nunca en BD ni en logs. En desarrollo
  `deploy/secrets/` queda en 0700 y los ficheros en 0644 porque el contenedor corre
  con UID 65532; en producción usa el gestor de secretos o 0400 con el montaje
  adecuado.
- Backup de PostgreSQL y de la master key por separado; el drill de restauración
  debe ejecutar `keys verify` con la clave del backup.

## Secretos y configuración

- Redacción automática de tokens, contraseñas, TOTP y secretos en logs.
- `zeroize` para material sensible en memoria: pendiente de endurecimiento; no se
  afirma como control implementado.
- Configuración validada al arrancar: issuer, cookies seguras, longitud de master key, URL de BD, proxies de confianza.
- Fallo rápido ante configuración insegura en producción.

## Correo saliente

| Control | Valor |
|---|---|
| Autenticación | `password` (`AUTH PLAIN`/`LOGIN`) u `oauth2` (`AUTH XOAUTH2`) |
| Contraseña SMTP | AES-256-GCM con HKDF-SHA-256 y AAD de columna; nunca en claro. Un par sin ciphertext no exige clave |
| Refresh token OAuth2 | AES-256-GCM con HKDF-SHA-256 y AAD de columna en `email_settings`; nunca en configuración, logs ni respuestas |
| Access token | Solo en memoria, renovado 60 s antes de caducar |
| Scopes OAuth2 | `https://outlook.office.com/SMTP.Send offline_access` (mínimo) |
| Client secret | Fichero o entorno (`NEOID_EMAIL_OAUTH2_CLIENT_SECRET_FILE`), nunca en BD ni logs |
| Conexión y desconexión | Auditadas (`admin.email.update`, `admin.email.oauth2.disconnect`) |
| Rotación del refresh token | Si el proveedor emite uno nuevo, se persiste el nuevo |
| Fallo de renovación | Error de envío; no se degrada a contraseña |

## Avisos de seguridad

- Preferencia por identidad (`identities.notify_security_email`, activa por defecto).
- Se envían en un inicio de sesión desde una IP distinta, al cambiar la contraseña y al restablecerla.
- El aviso solo incluye la IP y una recomendación; nunca tokens ni datos sensibles.
- El envío es asíncrono y no bloquea ni altera la decisión de autenticación.

## Registro y auditoría

Se auditan, como mínimo:

```text
auth.login.succeeded / auth.login.failed
auth.mfa.enrolled / auth.mfa.verified / auth.mfa.failed
auth.recovery.requested / auth.recovery.completed
session.created / session.revoked / session.expired
org.created / org.updated / org.archived
member.invited / member.joined / member.updated / member.removed
group.created / group.updated / group.deleted / group.member_added / group.member_removed
role.created / role.updated / role.assigned / role.unassigned
app.created / app.updated / client.created / client.secret_rotated / client.disabled
oidc.code.issued / oidc.token.issued / oidc.refresh.reused / oidc.token.revoked
key.rotated / key.retired
access.denied
```

Cada evento incluye actor, organización, objetivo, resultado, IP, request ID y metadatos acotados. Sin secretos ni tokens.

## Dependencias y cadena de suministro

- `Cargo.lock` y `pnpm-lock.yaml` versionados.
- `cargo-deny` (advisories, licencias, bans) y `cargo-audit` en CI.
- Toolchain fijada en `rust-toolchain.toml`.
- Imagen non-root, rootfs read-only, sin shell en producción.
- SBOM en cada release.
- Revisión de dependencias nuevas en el PR.

## Respuesta a incidentes

1. Revocar sesiones y familias de refresh afectadas.
2. Rotar secretos de clientes comprometidos.
3. Rotar claves de firma si hay sospecha de exposición.
4. Exportar auditoría del periodo.
5. Documentar causa, alcance y acciones en `docs/operations/incidents/`.
