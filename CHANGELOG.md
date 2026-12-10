# Changelog

Todos los cambios relevantes de NeoID se documentan aquí.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el versionado descrito en [ADR-0005](docs/adr/0005-versioning-and-release.md).

## [Unreleased]

### Security

- Autorización: retirar un rol o sacar a un miembro de un grupo exige poseer los permisos que se retiran; asignación y retirada se validan dentro de la misma transacción y bajo el bloqueo de organización (CWE-285, CWE-367).
- OIDC: la política de acceso y los scopes permitidos al cliente se revalidan al aprobar el consentimiento y al canjear el código, no solo al iniciar la autorización.
- Logout OIDC: se rechaza un `id_token_hint` caducado.
- API: el throttle OAuth se keya por IP y solo cuenta respuestas de error; `Cache-Control: no-store` en `/v1/*`; `X-Forwarded-For` se parsea como dirección IP.
- Correo: el envío SMTP sale del worker async (`spawn_blocking`) tanto en el gateway como en la prueba de correo.
- Preferencias: desactivar los avisos de seguridad exige step-up.
- Branding: `logo_url` rechaza URLs relativas al protocolo (`//host`) y barras invertidas.
- Gateway de correo: límite por IP antes de autenticar y aviso de log en cada 401.
- API: los rechazos de extractores, el timeout, el 405 y el 413 se normalizan a `problem+json`.
- Avatares: se rechazan imágenes con más de 8192 px por lado o 40 MP, leyendo la cabecera del formato.
- Aplicaciones: el espacio de nombres global (slug, `client_id`, permisos) se documenta como riesgo aceptado en ADR-0009, con step-up y auditoría como controles compensatorios.

## [0.5.1] - 2026-12-10

### Added

- Nombre visible del remitente en el correo: `email_settings.from_name` (migración `0032_email_from_name.sql`), `NEOID_EMAIL_FROM_NAME` y campo «Nombre del remitente» en la consola. El gateway interno usa `NEOID_EMAIL_GATEWAY_SENDERS=neolist=NeoList,neodos=NeoDOS` y resuelve el nombre por el token del servicio, nunca por el cuerpo de la petición.
- Gateway de correo interno `POST /v1/internal/email` autenticado con `NEOID_EMAIL_GATEWAY_TOKEN` o tokens por servicio en `NEOID_EMAIL_GATEWAY_TOKENS` (mínimo 32 bytes, admiten `_FILE`); otros servicios envían plantillas del servidor (`workspace_invitation` es/en) con la configuración SMTP/OAuth2 de NeoID. Límite de 60 envíos por servicio y minuto (`NEOID_EMAIL_GATEWAY_RATE_LIMIT`). Cada envío se audita como `email.gateway.sent` con el servicio. La ruta queda desactivada sin token y exime CSRF porque usa autenticación de servicio.
- Passkeys WebAuthn como segundo factor del login con `webauthn-rs 0.6.2`: registro, listado, renombrado y borrado desde la cuenta; `LoginResponse.methods` indica `totp` y `webauthn`; la sesión resultante es `pwd + webauthn` con `aal=2`. La passkey es la opción principal del login y el OTP queda como alternativa. Ver ADR-0019.
- Step-up con passkey para operaciones sensibles (`/v1/auth/webauthn/step-up/start|finish`); `require_step_up` exige elevación si la identidad tiene TOTP o passkey. Migración `0030_webauthn_step_up.sql`.
- La sesión expone `passkey_enabled` para que la consola ofrezca step-up con passkey sin depender de TOTP.
- Migración `0029_webauthn.sql` con `webauthn_credentials` y `webauthn_challenges` (estado de ceremonia en servidor, 5 min, consumo único, 5 intentos) y purga en `cleanup`.
- Configuración `NEOID_WEBAUTHN_RP_ID`, `NEOID_WEBAUTHN_RP_ORIGIN` y `NEOID_WEBAUTHN_RP_NAME`; sin RP ID y origen, WebAuthn queda deshabilitado y se rechazan IP como RP ID.
- Endpoints `POST /v1/auth/webauthn/register/start|finish`, `POST /v1/auth/webauthn/authenticate/start|finish`, `GET /v1/auth/webauthn/passkeys` y `PUT|DELETE /v1/auth/webauthn/passkeys/{id}`.
- Auditoría `auth.webauthn.enrolled|updated|removed|verified|failed`; el reset administrativo y el break-glass eliminan también las passkeys.
- Consola: opción «Usar passkey» en el segundo factor, inscripción de passkey cuando la organización exige factor y sección **Passkeys** en Mi cuenta, con i18n es/en.
- Imagen de perfil por identidad: `PUT|DELETE /v1/auth/avatar` (cuerpo binario, PNG/JPEG/WebP hasta 2 MiB) y `GET /avatars/{token}` público, cacheable e incrustable desde otras aplicaciones. La sesión expone `avatar_url` y UserInfo/`id_token` emiten el claim estándar `picture`.
- Migración `0031_identity_avatar.sql` con `avatar_token`, `avatar_content_type`, `avatar_size_bytes` y `avatar_updated_at`; el token rota en cada subida y el fichero anterior se borra.
- Configuración `NEOID_AVATAR_DIRECTORY` y `NEOID_AVATAR_MAX_BYTES`; volumen `avatar-data` en Compose y cabeceras CORS/CORP para `/avatars/*`.
- Consola: sección **Imagen de perfil** en Mi cuenta para subir, cambiar y quitar la imagen.
- Consola de administración: las propiedades de cada usuario indican si tiene imagen de perfil (`has_avatar` en `/v1/admin/users`).
- Los iconos de la consola vienen de NeoUI 0.2.3; se elimina la copia local.

- La consola muestra las novedades de la versión actual con el componente compartido `ReleaseNotes` de NeoUI 0.2.1 y `GET /v1/system/changelog`.

- CI compila el bundle real (`VITE_API_MODE=http VITE_BASE=/app/`) y ejecuta un smoke test que sirve `/app/` y comprueba el asset JavaScript.
- Revisión de cierre de seguridad M7 en `docs/audits/m7-security-review-2026-11.md`.
- Rotación de claves de firma con solapamiento JWKS y rotación de la master key con generaciones por fila, lectura dual y recifrado de firma, TOTP y correo (`keys rotate`, `keys reencrypt`, `keys verify`).
- Migración `0022_master_key_versions.sql` con `key_version` en `signing_keys`, `totp_factors` y `email_settings`, y restricciones de integridad de los pares ciphertext/nonce.
- Migración `0023_crypto_format_versions.sql` con `crypto_version`, formato v2 con HKDF-SHA-256 y AAD ligado a fila, y sesiones de inscripción obligatoria de MFA.
- Migración `0025_platform_admin_bootstrap.sql` con el marcador de siembra única de `NEOID_ADMIN_IDENTITIES`.
- Migración `0026_session_auth_time.sql` con `last_authenticated_at`, independiente del consumo del step-up, para `auth_time` OIDC.
- La política `mfa_required` de una organización obliga a inscribir un factor; la sesión intermedia solo permite inscripción, sesión y logout.
- MFA obligatorio para `platform_admin`: sin factor la sesión solo permite inscripción/logout; con factor y `aal=1`, step-up. La puerta se aplica a OIDC (authorize, canje, refresh y UserInfo), cambio de organización y guard de permisos. Break-glass `neoid-server admin reset-mfa <identity-id> --reason ...` auditado con host, entorno, motivo, `operation_id` y resultado.
- `cleanup` purga factores TOTP desactivados y claves de firma retiradas con más de 30 días.
- Endpoint `POST /v1/auth/mfa/recovery-codes` para regenerar los códigos de recuperación con un step-up fresco; el step-up se consume en la misma transacción y los códigos anteriores dejan de valer.
- La política `mfa_required` se evalúa contra la organización de cada operación de tenant y contra la organización indicada en OIDC, no solo al iniciar sesión.
- Endpoint `DELETE /v1/admin/users/{user_id}/mfa` para que un administrador con step-up desactive el segundo factor y revoque las sesiones del usuario, auditado como `admin.user.mfa.reset`, con acción **Restablecer segundo factor** en la consola de usuarios.
- Cadena de integridad SHA-256 en `audit_events`, relleno en `migrate`, comandos `audit verify`/`audit backfill` y trigger que exige hash.
- Consulta de auditoría con filtros, cursor, exportación JSONL/CSV y permisos `org.audit.read`/`platform.audit.read`.
- Taxonomía de eventos de auditoría en `docs/security/audit-events.md` y emisión de consentimiento, código y tokens OIDC.

### Changed

- La documentación de NeoDNS refleja el contrato real de NeoDNS 0.5: cliente confidencial con secreto, once permisos y la matriz de roles de `neodns-core::permissions`; `0033_neodns_contract_alignment.sql` completa el catálogo y los roles de `0028` en las bases ya migradas y retira el cliente público sembrado si nunca se usó.
- Un passkey registrado cuenta como segundo factor para `mfa_required`, la política de administradores y el gate de sesión; mientras WebAuthn no esté configurado, las credenciales almacenadas no satisfacen la política.
- El reset administrativo y `admin reset-mfa` eliminan también las passkeys y sus challenges, y reportan `passkeys_removed` en la auditoría.
- Política de MFA para usuarios no administradores: opcional salvo `mfa_required` de la organización; la desactivación sigue exigiendo contraseña y step-up y revoca todas las sesiones.
- `keys reencrypt` recifra los tres almacenes cifrados y es idempotente y reanudable; `keys verify` es la puerta para retirar la clave anterior.
- `NEOID_MASTER_KEY_NEW[_FILE]` se elimina: la rotación usa `NEOID_MASTER_KEY`, `NEOID_MASTER_KEY_VERSION` y `NEOID_MASTER_KEY_PREVIOUS` en la misma configuración que el servidor.
- La documentación de rotación (ADR-0017, ADR-0018, controles, despliegue y perfil OIDC) refleja el alcance real y el runbook.
- `NEOID_ADMIN_IDENTITIES` solo siembra `platform_admins` en el primer bootstrap (marcador `platform_admin_bootstrap`); después la tabla es la fuente de verdad y la revocación por API es efectiva sin reiniciar. Vaciar la tabla no vuelve a sembrar la variable.
- Las familias de refresh persisten `auth_time`, `amr` y `aal`; el refresh usa la evidencia actual de la sesión y revoca familia y sesión si la política de admin deja de cumplirse.
- Las sesiones restringidas por MFA pueden listar y revocar sus propias sesiones; el resto de recursos sigue bloqueado.
- La inscripción y confirmación de TOTP exigen la contraseña actual sin normalizarla (se respetan espacios iniciales, finales y contraseñas de solo espacios); desactivar MFA, cambiar la contraseña o revocar `platform_admin` revoca las sesiones existentes en la misma transacción.

### Fixed

- El scope `neoid.permissions` activa el claim `permissions` con todas las claves efectivas de la aplicación (roles y grupos, catálogo declarado y `client_allowed_scopes`), sin exigir además cada scope de permiso; sin ese scope se mantiene el filtrado por scopes solicitados.
- La consola resincroniza el step-up cada 15 s, tipa errores `problem+json`, vuelve a login en 401 y distingue 429/500 de credenciales incorrectas.
- El diálogo de roles compara contra una instantánea original y ejecuta `assignRole`/`unassignRole` reales, recargando desde el servidor; el mock incluye `org.role.assign`.
- El backup cifrado calcula el SHA-256 del `.age` final; el restore verifica el checksum, descifra a un temporal y pasa la URL de BD por fichero, sin contraseña en argumentos.
- Todas las respuestas incluyen cabeceras de seguridad; el cuerpo HTTP se limita a 2 MiB y los endpoints OAuth tienen un límite compartido por IP/ruta con 429 y `Retry-After`.
- Las denegaciones MFA de tenant y las sesiones expiradas emiten `auth.mfa.failed` y `session.expired`; los errores de auditoría se registran.
- Aceptar una invitación asigna el rol de la invitación, el `default_role_id` de la organización o `member`; el rol por defecto tiene FK y trigger de misma organización.
- `compose.lan.yaml` usa el host público como issuer y declara proxies de confianza; la CA de PostgreSQL se conserva y hay runbook de renovación a 397 días.
- El arranque descifra siempre una muestra de TOTP, correo y claves de firma; las filas en formato cripto legacy fallan salvo `NEOID_ALLOW_LEGACY_CRYPTO=1`.
- `/readyz` falla si hay migraciones fallidas o pendientes comparando las aplicadas con las embebidas en el binario.
- Las mutaciones de tenant protegidas por permiso (`POST`/`PUT`/`PATCH`/`DELETE`) exigen step-up fresco cuando la identidad tiene segundo factor; las lecturas no.
- La cuota de invitaciones se cuenta e inserta en la misma transacción con advisory lock por organización/actor; aceptar una invitación solo reactiva `invited`, no `suspended`/`removed`.
- `safeContinue` resuelve la URL contra el origen actual y rechaza `\`, controles, `%5C`, `%09`, `..`, esquemas y credenciales; las rutas internas siguen funcionando.
- OIDC aplica `max_age` y `prompt=login` forzando reautenticación; `prompt=none` sin sesión devuelve `login_required` al `redirect_uri` validado. `auth_time` ya usa la autenticación real.
- El consentimiento OIDC reclama la petición con un `UPDATE ... WHERE completed_at IS NULL RETURNING`; dos decisiones concurrentes solo emiten un código.
- Los logs redactan el token de invitación, el `X-Request-Id` se genera siempre en servidor y la exportación CSV neutraliza fórmulas.
- El reenvío de verificación de email tiene throttle atómico por email/IP y crea como máximo un token nuevo por ventana; el SMTP se ejecuta fuera del worker y la respuesta es uniforme.
- Una nueva solicitud de reset invalida los tokens de reset anteriores en la misma transacción; solo el más reciente sigue siendo válido.
- Desactivar o suspender un administrador elimina `platform_admins` y sus roles de plataforma; el último administrador no puede revocarse. `move_user` rechaza membresías con roles/grupos, revoca sesiones y audita origen/destino en la transacción.
- La confirmación de inscripción MFA rota el token de sesión: el token anterior deja de servir y el nuevo queda `aal=2`. El rehash de login ocurre bajo el bloqueo de identidad, por lo que no revive una contraseña cambiada en paralelo.
- La suspensión, baja o movimiento de un owner comprueba y muta bajo el lock de la organización, contando owners con identidad activa; dos operaciones concurrentes no pueden dejar cero owners.
- La creación de aplicaciones rechaza slugs reservados (`platform`, `org`, `neoid`, `openid`, `profile`, `email`, `offline_access`) y claves de permiso preexistentes, y no concede al `owner` claves de otro namespace.
- El canje de código, el refresh y UserInfo exigen que la sesión no haya superado `idle_expires_at`; el refresh no desliza el idle. Una sesión inactiva deja de emitir tokens aunque su refresh siga vigente.
- Rotar la master key ya no deja inaccesibles los secretos TOTP ni las credenciales SMTP/OAuth2.
- La confirmación de enrollment rechaza un código inválido en lugar de activar el factor.
- Los recovery codes siguen siendo utilizables cuando el secreto TOTP no se puede descifrar, y un fallo criptográfico no consume intentos de throttle.
- El correo falla cerrado y registra el error en lugar de convertir un fallo de descifrado en credenciales vacías.
- Se valida la longitud del nonce antes de pasarlo a AES-GCM.
- El material sensible en memoria se borra con `zeroize` (`Secret` y claves derivadas).
- La restricción de inscripción MFA se aplica también a `TenantScope`, al guard de permisos, a la autorización OIDC y a los handlers que leen la sesión directamente.
- OIDC resuelve la organización de la política igual que la de emisión (incluida la membresía única cuando la sesión no tiene organización activa), y el consentimiento, el canje y el refresh vuelven a comprobar membresía y `mfa_required`.
- Cambiar a una organización que exige MFA ya no conserva una sesión `aal=1`: sin factor se crea una sesión de inscripción y con factor se exige step-up antes de fijar el tenant.
- El acceso directo por path a una organización que exige MFA se deniega aunque la sesión se creara antes de la membresía o del cambio de política.
- El step-up se aplica y rota el token en un único compare-and-swap; una rotación concurrente no hereda la elevación.
- Una identidad suspendida deja de validar sesiones y no puede completar un challenge MFA pendiente.
- Los pares de correo sin ciphertext ya no exigen la clave anterior al arrancar y el recifrado normaliza sus versiones.
- El arranque descifra una muestra de cada almacén cifrado y falla cerrado si la master key configurada no puede leerla; una fila heredada solo omite el sondeo de su propio almacén.
- La sesión deja de estar anclada a una organización cuya membresía desaparece, también si era una sesión de inscripción, y pasa a verificación si el factor ya existe.
- El correo heredado (formato v1) se descifra con su AAD vacío original; el formato v2 mantiene el AAD de columna.
- La inscripción MFA muestra los códigos de recuperación y exige confirmar que se han guardado antes de continuar.
- El reset o la desactivación de MFA esperan a que termine cualquier `verify_mfa` en curso y no dejan sesiones `aal=2` creadas después del barrido; el challenge, el bloqueo y la sesión comparten una única conexión.
- El login verifica la contraseña y crea el challenge o la sesión bajo el bloqueo de identidad, así que un cambio de contraseña concurrente no deja una sesión autenticada con la contraseña anterior.
- El refresh token se reclama con un `UPDATE` condicional: dos refresh concurrentes solo rotan una vez; un reintento dentro de 2 s se rechaza sin cerrar la sesión y una reutilización posterior revoca la familia. Un fallo al emitir el token nuevo en un canje revoca solo la familia de ese canje; en refresh revoca familia y sesión. La sesión se revalida antes de responder.
- `auth_time` de códigos y tokens usa `COALESCE(step_up_at, created_at)` de la sesión, no la hora de emisión, y se recalcula en el canje y el refresh.
- Cambiar la contraseña bloquea la identidad, verifica el hash bajo el bloqueo, invalida los challenges MFA pendientes y revoca las sesiones en la misma transacción; los intentos se limitan por identidad e IP.
- La retirada de `platform_admin` borra la fila, retira los roles de plataforma y revoca las sesiones; la auditoría se escribe en la misma transacción.
- Los eventos de auditoría críticos de OIDC fallan cerrados; las denegaciones y revocaciones registran el fallo con `tracing::error!`. Login/MFA, cambio de contraseña, reset, cambio de estado y baja de usuario revocan y auditan en la misma transacción.
- El bootstrap de administradores usa un lock de asesoría y siembra la tabla y el marcador en una única transacción.
- El reset administrativo de MFA, la revocación de sesiones y el evento de auditoría se confirman en una sola transacción; un usuario inexistente devuelve 404 y el auto-reset 409.
- Los eventos de auditoría conservan las referencias históricas al borrar identidades u organizaciones; la cadena sigue verificable.

## [0.5.0] - 2026-11-28

### Added

- Aplicaciones por organización, permisos con namespace propio, políticas de acceso por membresía, grupos o roles, y clientes OAuth públicos o confidenciales con redirect URIs exactas.
- Migración `0020_applications_oidc.sql` con aplicaciones, scopes, clientes, consentimientos, códigos, familias de refresh, denylist de acceso y claves de firma.
- Proveedor OpenID Connect/OAuth 2.0 en `/oauth2/*` con Authorization Code + PKCE S256, `state` y `nonce` obligatorios, consentimiento, selección de organización, discovery, JWKS y claves RS256 persistidas cifradas con la master key.
- ID token y access token RS256, refresh rotation con detección de reutilización, UserInfo, revocación ligada al cliente y logout con revocación de familia y sesión.
- Scopes `openid`, `profile`, `email`, `offline_access`, `neoid.roles` y `neoid.permissions`; cada permiso de aplicación se expone como scope 1:1 y viaja en el claim `permissions`.
- Endpoints de administración de aplicaciones y clientes en `/v1/organizations/{id}/applications`, con contrato OpenAPI.
- Consola de consentimiento, selección de organización y administración de aplicaciones y clientes.
- Arnés de conformidad en `crates/neoid-api/tests/oidc_api.rs`, con validación del ID token mediante `openidconnect` 4.1, dos aplicaciones, casos negativos y cross-tenant.

### Changed

- Licencia del repositorio fijada como Apache-2.0 (D13, [ADR-0012](docs/adr/0012-apache-2.0-license.md)).
- ADR-0014 documenta la excepción de CSP para estilos inline; ADR-0015 aplaza la cadena de hashes de auditoría a M7.
- ADR-0016 sustituye ADR-0013: el throttle pasa a PostgreSQL y deja de ser una limitación de 0.x.
- `NEOID_ADMIN_IDENTITIES` se documenta como bootstrap; la revocación se hace por la API de administración.
- La consola de login retoma la petición OIDC mediante `continue` y las pantallas de consentimiento y organización.
- Versión 0.5.0 (M6 — Aplicaciones y OIDC/OAuth).

### Security

- `audit_events` es append-only para `neoid_app`: la migración `0018` retira `UPDATE` y `DELETE`.
- Invitaciones y membresías auditadas; máximo de 10 invitaciones por actor y organización en una hora.
- Las organizaciones suspendidas o archivadas no se resuelven, no aparecen en el listado y no aceptan invitaciones.
- El throttle persiste en PostgreSQL (`throttle_entries`, claves SHA-256 de cuenta e IP); dos instancias comparten el estado y los bloqueos sobreviven a reinicios (ADR-0016).
- TLS obligatorio para SMTP en producción.
- `cleanup` purga sesiones caducadas o revocadas (7 días), challenges MFA (1 día), invitaciones (30 días), entradas de throttle (1 día) y estado OIDC caducado (authorization requests, familias de refresh y revocaciones de acceso), además de los tokens de email.
- La consola pide step-up antes de las mutaciones de administración y reintenta la acción.
- La reutilización de refresh revoca familia, sesión y aceptación posterior del access token; UserInfo exige sesión viva.
- La revocación de tokens exige autenticación del cliente propietario; redirects no registradas nunca reciben errores redirigidos.

## [0.4.0] - 2026-11-28

### Added

- Catálogo global de permisos de plataforma, organización y aplicaciones, y roles de sistema `owner`, `admin`, `member`, `platform_admin` y `platform_auditor`.
- Migración `0016_authorization.sql` con permisos, roles, asignaciones, grupos y siembra automática para organizaciones existentes y nuevas.
- Roles personalizados por organización, asignación directa a membresías y asignación mediante grupos.
- Evaluación de permisos efectivos, middleware de autorización por endpoint y auditoría `access.denied`.
- Endpoints de roles, grupos, asignaciones y `/me/permissions`, con contrato OpenAPI.
- Protección del último owner en asignaciones y en la administración de usuarios.
- Pantallas de grupos y roles en la consola, con matriz de permisos, miembros y asignación.
- Prueba de concepto OIDC en `neoid-oidc`: código de un solo uso, PKCE S256, nonce, JWT RS256 `at+jwt`, discovery y JWKS.
- ADR-0011 y ratificación de D2/D3; el arnés HTTP completo queda para M6.
- Backfill `0017_backfill_membership_roles.sql` para vincular membresías existentes a sus roles.

### Security

- El throttling de login MFA se aplica por cuenta e IP entre challenges; tras 10 fallos en 15 minutos `/v1/auth/mfa/verify` responde `429`.
- Un actor no puede asignar ni crear roles con permisos que no posee.
- Retirar el último owner activo de una organización se rechaza de forma transaccional.
- Toda denegación de permiso audita actor, organización, permiso y request id.
- Las consultas de roles, grupos y asignaciones están acotadas por organización; un recurso ajeno devuelve 404.

### Changed

- `MemberResponse` incluye `membership_id` para asignar roles desde la consola.
- Versión 0.4.0 (M5 — Autorización).

## [0.3.0] - 2026-11-28

### Added

- Segundo factor TOTP (RFC 6238) con secreto de 160 bits cifrado con AES-256-GCM y AAD del factor, ventana ±1 paso y rechazo de replay por `last_used_step`.
- Enrollment guiado con QR SVG, secreto base32 y confirmación obligatoria; la consola muestra los códigos de recuperación una sola vez.
- Diez códigos de recuperación de 128 bits con hash SHA-256 y consumo atómico de un solo uso.
- Login en dos pasos: `POST /v1/auth/login` devuelve un challenge cuando hay MFA y `POST /v1/auth/mfa/verify` crea la sesión con `amr={pwd,totp}` o `{pwd,recovery}` y `aal=2`.
- Step-up de 5 minutos para operaciones sensibles (`PUT /v1/auth/password`, revocación global y desactivación de MFA) con rotación del token, `POST /v1/auth/step-up` y error `urn:neoid:step-up-required`.
- Endpoints `GET/POST/DELETE /v1/auth/mfa`, `POST /v1/auth/mfa/enroll` y `POST /v1/auth/mfa/enroll/confirm`, con contrato OpenAPI.
- Pantallas de la consola para login en dos pasos, activación con QR, recovery codes, desactivación y step-up.
- La administración de usuarios muestra si el segundo factor está configurado, tanto en la tabla como en las propiedades.
- Migración `0013_mfa.sql` con `totp_factors`, `recovery_codes`, `mfa_challenges` y `sessions.step_up_at`.

### Security

- El secreto TOTP nunca se devuelve tras el enrollment ni se escribe en logs; solo se guarda cifrado con la master key externa.
- Un código TOTP o de recuperación aceptado no se puede reutilizar; el consumo es atómico en PostgreSQL.
- Los challenges de login caducan en 5 minutos y se consumen tras 5 intentos fallidos.
- La desactivación de MFA exige contraseña y step-up reciente.
- El 429 de autenticación incluye `Retry-After` (deuda de M3).

### Fixed

- El throttle sigue `controls.md`: 10 fallos por cuenta, ventana de 15 min, backoff 1→2→4…30 s y bloqueo de 15 min; el `Retry-After` ya se envía.
- La política efectiva de contraseña y sesión se calcula como la más estricta de las organizaciones activas: mínimo de contraseña, idle y absoluta se aplican al cambiar la contraseña y al crear o cambiar de organización.
- Los eventos de autenticación (`auth.login.*`, `auth.mfa.*`, `auth.recovery.*`, `auth.password.changed`, `session.created`, `session.revoked`) se registran en la auditoría.
- Nuevos tests de caducidad idle/absoluta, token inválido, revocación global e individual, reset caducado o inexistente, política de organización, auditoría y tiempos equiparables.
- `GET /v1/auth/sessions` lista las sesiones vivas del propietario y `DELETE /v1/auth/sessions/{id}` revoca una concreta; revocar la actual limpia la cookie.

### Changed

- Las sesiones exponen `amr`, `aal` y `step_up_fresh` en `GET /v1/auth/session`.
- Las sesiones guardan sus límites efectivos (`idle_seconds`, `absolute_seconds`) y los recalculan al cambiar de organización (migraciones `0014_session_policy.sql` y `0015_session_equal_limits.sql`).
- Versión 0.3.0 (M4 — MFA y step-up y deuda de M3).

## [Unreleased]

### Added

- Rotación de claves de firma con solapamiento JWKS y rotación transaccional de la master key (`keys rotate`, `keys reencrypt`), con recarga en caliente.
- Cadena de integridad SHA-256 en `audit_events`, relleno en `migrate`, comandos `audit verify`/`audit backfill` y trigger que exige hash.
- Consulta de auditoría con filtros, cursor, exportación JSONL/CSV y permisos `org.audit.read`/`platform.audit.read`.
- Taxonomía de eventos de auditoría en `docs/security/audit-events.md` y emisión de consentimiento, código y tokens OIDC.

### Added

- Preferencias de cuenta: zona horaria IANA validada en servidor y avisos de seguridad por email (nuevo inicio de sesión desde otra IP, cambio y restablecimiento de contraseña).
- La consola procesa `?reset=` del correo de recuperación y abre el formulario con el token ya rellenado.
- Verificación de correo por HTTP: `POST /v1/auth/email/verify` consume el token y activa la identidad, `POST /v1/auth/email/verification` reenvía con respuesta uniforme y throttle, y la consola procesa `?verify=` y ofrece reenviar desde el login.
- Correo saliente con OAuth2 (`XOAUTH2`) para Outlook y Microsoft 365: flujo de dispositivo `neoid-server email-oauth2`, refresh token cifrado en `email_settings`, renovación automática del access token, conexión y desconexión auditadas y ADR-0010.
- ADR-0009: permisos por aplicación con scopes 1:1 y claim `permissions`.
- Diseño de integración de NeoDNS con permisos de zonas, registros y administración.

### Changed

- La consola se divide en módulos por dominio (`auth`, `layout`, `organizations`, `account`, `admin`) y `App.tsx` queda como composición de providers y arranque.
- El build de la imagen reutiliza el registro y `target/` de Cargo con cache mounts de BuildKit, así que un cambio de código ya no recompila todas las dependencias.

### Fixed

- SMTP usa STARTTLS en cualquier puerto distinto de 465; antes `lettre` intentaba TLS implícito y el envío por 587 fallaba con `InvalidContentType`.
- La verificación de correo usaba un mailer de descarte en el estado, así que nunca se enviaba; ahora comparte el mailer configurado.
- Los controles de formulario ya no desbordan su contenedor ni generan scroll horizontal.

## [0.2.2] - 2026-11-26

### Added

- Configuración de correo editable desde la consola: modo SMTP, archivo local o descarte, remitente, TLS y correo de prueba.
- Contraseña SMTP cifrada con AES-256-GCM mediante `master_key`, sin devolverla por la API.
- Invitaciones por correo con consulta pública del token y aceptación autenticada.
- Selector de organización persistente en la sesión mediante `POST /v1/auth/organization`.
- Secciones plegables en Configuración y vista compacta para mostrar solo los apartados principales.

### Changed

- Los grupos de navegación arrancan desplegados en escritorio y plegados en móvil.
- El token de invitación se elimina de la barra de direcciones después de leerlo.
- Los envíos SMTP tienen un tiempo máximo de espera de 15 segundos.

### Security

- Los cambios de configuración de correo se registran en la auditoría con el actor y el recurso.
- Nueva prueba negativa: los endpoints de correo exigen administrador de plataforma.
- Nuevas pruebas de cambio de organización sin membresía, invitación a otro correo y reutilización de token.

## [0.2.1] - 2026-11-26

### Added

- Tema claro/oscuro/sistema por identidad, guardado en el perfil y expuesto en la cabecera.
- Administradores de plataforma persistidos en `platform_admins`.
- Gestión de usuarios desde la consola: creación, estado, edición de nombre e idioma, rol de administrador, movimiento entre organizaciones y propiedades detalladas.
- Preferencias de cuenta para todos los usuarios: tema e idioma, sin acceso al panel de administración.
- Cambio de contraseña desde la cuenta con verificación de la actual y revocación de sesiones.
- i18n es/en en login, navegación, usuarios, propiedades y configuración.
- Branding editable: nombre del producto y logo.
- Iconos locales de IconMCP y contenido centrado en pantallas anchas.
- NeoUI 0.1.4: diálogos sin scroll innecesario, desplegables pulidos y campos igualados solo en fila.

### Security

- Throttle también en la solicitud de recuperación, con respuesta uniforme.
- IP real del cliente desde proxies de confianza; se elimina el bloqueo global por `"unknown"`.
- Validación de `Origin`/`Sec-Fetch-Site` en mutaciones autenticadas por cookie.
- CSP, Permissions-Policy, COOP/CORP y `Cache-Control: no-store` en la API.
- Envío de correo de recuperación fuera del camino de respuesta para no filtrar tiempos.
- OpenAPI cubre los endpoints de autenticación y organizaciones.

## [0.2.0] - 2026-11-24

### Added

- Arquitectura modular, modelo de datos, análisis de seguridad y perfil OIDC.
- Roadmap por hitos con criterios de aceptación verificables.
- ADRs fundacionales y registro de decisiones pendientes.
- Guía de repositorio para agentes y personas colaboradoras.
- Workspace Cargo con los doce crates del monolito modular y toolchain fijada en Rust 1.90.
- `cargo xtask check-arch`: límites de módulos y ciclos verificados contra `cargo metadata`.
- CI de backend, arquitectura, dependencias y Conventional Commits.
- API Axum con errores `application/problem+json` (RFC 9457), identificador de petición UUIDv7, timeouts y captura de pánicos.
- Endpoints operativos `/healthz`, `/readyz` (base de datos y migraciones) y `/metrics` (Prometheus, desactivado por defecto).
- Pool SQLx, migraciones forward-only ejecutadas con `neoid-server migrate` bajo advisory lock.
- Subcomando `healthcheck` para imágenes sin shell y apagado ordenado con SIGTERM.
- Una línea de log por petición con `request_id`, método, ruta, estado y latencia.
- Contrato OpenAPI 3.1 generado desde los handlers, servido en `/openapi.json` y verificado sin drift en CI.
- `cargo audit` junto a `cargo-deny`, con las exclusiones documentadas de drivers sqlx deshabilitados.
- Identidades globales con email normalizado, email primario único y verificación por token hasheado de un solo uso.
- Organizaciones con slug inmutable, políticas de sesión/contraseña validadas y estados de ciclo de vida.
- Tests de integración contra PostgreSQL real en el job `database`.
- PostgreSQL con TLS obligatorio y roles separados: `neoid_owner` para migraciones y `neoid_app` con DML acotado.
- Timeouts de sentencia, lock y transacción idle en cada conexión de la aplicación.
- Imagen de PostgreSQL fijada por digest, límites de memoria/CPU y logs acotados.
- Backups cifrados con checksum, guion de restauración verificada y comando `cleanup` para tokens caducados.
- Membresías e invitaciones con token hasheado, caducidad, revocación y aceptación por email verificado.
- `TenantScope` no falsificable, extraído de la ruta y la identidad, con 404 uniforme y auditoría de cada denegación.
- Resolución y cambio de organización activa limitados a membresías `active`.
- Eventos de auditoría mínimos en `audit_events`, sin tokens ni PII.
- Endpoints de miembros e invitaciones bajo `/v1/organizations/{id}` protegidos por `TenantScope`.
- Consola web en `web/` sobre NeoUI 0.1 fijado por submódulo, con adaptador en memoria, axe y job de CI opcional.
- Node 24 en CI y en la consola.
- Argon2id, política de contraseñas y rehash transparente.
- Sesiones de 256 bits con cookie `HttpOnly`, idle 30 min, absoluta 12 h, rotación y revocación inmediata.
- Login, logout, recuperación de contraseña y cambio de organización con token rotado.
- Throttle por cuenta/IP con backoff exponencial y errores indistinguibles para usuarios inexistentes.
- Imagen distroless sin shell, usuario `nonroot` y raíz de solo lectura.
- Compose con PostgreSQL sin puertos públicos, servicio de migración previo, Caddy con TLS automático y secretos por fichero.
- Variables `NEOID_*_FILE` para leer configuración y secretos desde ficheros (Docker secrets, systemd `LoadCredential`).
- Guía de despliegue, copias de seguridad, actualización y métricas previstas.
- Guía de desarrollo local reproducible.
- ADR-0006 (configuración y secretos) y ADR-0007 (topología de despliegue), con índice de ADRs.
