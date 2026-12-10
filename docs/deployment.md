# Despliegue

Guía del despliegue de referencia: un host Linux con Docker y Docker Compose. El objetivo es un único servidor; el escalado horizontal llega con la puerta de 1.0.

```text
Internet ──► Caddy (TLS, 80/443) ──► neoid:8080 ──► PostgreSQL
```

## Requisitos

- Docker Engine 24 o superior con el plugin `docker compose`.
- Puertos 80 y 443 libres.
- DNS apuntando al host si se usa un dominio público.
- 2 GB de RAM y 5 GB de disco como mínimo.
- Arquitectura `linux/amd64`. No se publican imágenes ARM en M1; el build la fija explícitamente.

## Arranque rápido

```bash
git clone https://github.com/alexis900/NeoID.git
cd NeoID

./scripts/dev-secrets.sh

export NEOID_DOMAIN=localhost
docker compose up -d --build
```

`docker compose up` ejecuta, en orden:

0. `certs`: genera una CA interna y el certificado de `db` si no existen.
1. `db`: PostgreSQL 17 con TLS obligatorio, sin puertos publicados.
2. `migrate`: el mismo binario con el subcomando `migrate`. Aplica las migraciones y termina.
3. `neoid`: el servidor. Solo arranca si las migraciones terminaron con éxito.
4. `proxy`: Caddy, que publica 80 y 443.

Comprobación:

```bash
docker compose ps            # neoid debe estar healthy
curl -k https://localhost/healthz
curl -k https://localhost/readyz
```

La imagen incluye `LICENSE` en `/licenses/LICENSE` y el proxy sirve una copia en `/app/LICENSE`.

`-k` es necesario con `localhost` o una IP porque Caddy usa su CA interna. Con un dominio público el certificado es válido y no hace falta.

## Dominio y TLS

```bash
export NEOID_DOMAIN=id.example.com
export NEOID_ISSUER=https://id.example.com
docker compose up -d
```

Caddy obtiene el certificado por ACME con los puertos 80 y 443 abiertos. El `issuer` debe coincidir exactamente con la URL pública: es el valor de `iss` en los tokens OIDC.

Variables de entorno del despliegue:

| Variable | Por defecto | Uso |
|---|---|---|
| `NEOID_DOMAIN` | `localhost` | Dirección del bloque de Caddy |
| `NEOID_ISSUER` | `https://localhost` | Issuer OIDC; debe ser HTTPS |
| `ACME_EMAIL` | vacío | Contacto para la cuenta ACME |
| `NEOID_HTTP_PORT` | `80` | Puerto público de HTTP |
| `NEOID_HTTPS_PORT` | `443` | Puerto público de HTTPS |
| `NEOID_ADMIN_IDENTITIES` | vacío | Semilla inicial de administradores de plataforma, separados por comas; solo se aplica en el primer bootstrap (marcador `platform_admin_bootstrap`) |
| `NEOID_MASTER_KEY_VERSION` | `1` | Generación de la master key usada para nuevas escrituras |
| `NEOID_MASTER_KEY_PREVIOUS` | vacío | Clave anterior durante una rotación; admite `_FILE` |
| `NEOID_WEBAUTHN_RP_ID` | vacío | RP ID de WebAuthn; debe ser el dominio de la consola |
| `NEOID_WEBAUTHN_RP_ORIGIN` | vacío | Origen de la consola, por ejemplo `https://10-0-1-10.sslip.io` |
| `NEOID_WEBAUTHN_RP_NAME` | `NeoID` | Nombre mostrado por el autenticador |
| `RUST_LOG` | `info,tower_http=warn` | Filtro de logs |

## Passkeys y WebAuthn

WebAuthn no acepta una IP como RP ID. Mientras la consola se publique en
`https://10.0.1.10`, deja `NEOID_WEBAUTHN_RP_ID` y `NEOID_WEBAUTHN_RP_ORIGIN`
vacíos: la función queda deshabilitada y el resto del producto no cambia.

Para habilitarla:

1. Publica la consola en `https://10-0-1-10.sslip.io` con un certificado válido
   (el DNS resuelve a `10.0.1.10`).
2. Configura:
   ```bash
   NEOID_WEBAUTHN_RP_ID=10-0-1-10.sslip.io
   NEOID_WEBAUTHN_RP_ORIGIN=https://10-0-1-10.sslip.io
   NEOID_WEBAUTHN_RP_NAME=NeoID
   ```
3. Aplica las migraciones pendientes (`cargo run -p neoid-server -- migrate`) y reinicia el servicio.
4. Registra una passkey desde **Mi cuenta → Passkeys** y comprueba el login.

El `RP ID` queda ligado a las credenciales: cambiarlo invalida las passkeys
registradas. El issuer OIDC puede migrarse después, pero el origen de la consola
debe seguir siendo el configurado en `RP_ORIGIN`. NeoDNS y NeoList no necesitan
cambios de protocolo: el login y el segundo factor ocurren en la consola, y el
Custom Tab de Android usa el mismo origen web.

También se puede usar un nombre interno como `neoid.home.arpa`:

```bash
NEOID_WEBAUTHN_RP_ID=neoid.home.arpa
NEOID_WEBAUTHN_RP_ORIGIN=https://neoid.home.arpa
```

En ese caso el registro DNS debe apuntar a `10.0.1.10` y cada dispositivo debe
confiar en la CA que emite el certificado de la consola. `.home.arpa` no admite
certificados públicos, así que sin esa CA instalada WebAuthn no funcionará en el
móvil. Es una alternativa válida si ya distribuyes la CA interna; `sslip.io`
evita ese paso con un certificado público.

## Secretos

Nada sensible se versiona. `scripts/dev-secrets.sh` genera una vez. El directorio queda en `0700` y los ficheros en `0644`, porque Compose los monta directamente y el contenedor corre con el UID 65532:

| Fichero | Contenido |
|---|---|
| `deploy/secrets/bootstrap_password` | Contraseña del rol de bootstrap (solo init) |
| `deploy/secrets/owner_password` | Contraseña de `neoid_owner` (DDL y migraciones) |
| `deploy/secrets/app_password` | Contraseña de `neoid_app` (DML del servidor) |
| `deploy/secrets/database_url` | URL de la aplicación con `sslmode=verify-full` |
| `deploy/secrets/migration_database_url` | URL del owner para `migrate` |
| `deploy/secrets/master_key` | 32 bytes aleatorios en base64 |

### Roles de base de datos

La aplicación nunca usa el rol de bootstrap. `neoid_owner` es dueño de la base y del esquema y ejecuta las migraciones; `neoid_app` solo tiene `SELECT`, `INSERT`, `UPDATE` y `DELETE` sobre las tablas y `USAGE`/`SELECT` sobre secuencias. No puede crear, alterar ni borrar objetos. Los privilegios por defecto se aplican a las tablas que creen las migraciones futuras.

Los roles se crean al inicializar un volumen vacío. Si actualizas una instalación anterior, recrea el volumen (`docker compose down -v`) antes de arrancar.

### TLS interno

`certs` genera una CA propia y un certificado con `SAN=DNS:db`. PostgreSQL arranca con `ssl=on` y la aplicación exige `sslmode=verify-full` con `sslrootcert=/certs/ca.crt`; en producción la configuración rechaza cualquier URL sin `verify-full` o `verify-ca`. `scripts/backup.sh` cifra primero y calcula el SHA-256 del artefacto final; `scripts/restore-verify.sh` verifica el checksum, descifra con `BACKUP_AGE_IDENTITY` y usa `NEOID_DATABASE_URL_FILE`, nunca la contraseña en argumentos. Los certificados viven en el volumen `neoid_db-certs` y no se versionan. La CA se conserva (`ca.key`) para poder renovar el certificado del servidor antes de los 397 días con `renew-certs`; no se borra al generar. `compose.lan.yaml` usa `NEOID_PUBLIC_URL` (por defecto `https://neoid.home.arpa`) y `NEOID_TRUSTED_PROXIES` (por defecto la red Docker `172.16.0.0/12`); ajusta ambos al Caddy global real.

Compose los monta como secretos en `/run/secrets/` y la aplicación los lee mediante las variables `NEOID_DATABASE_URL_FILE` y `NEOID_MASTER_KEY_FILE`. Cualquier variable `NEOID_*` admite el sufijo `_FILE`, también en systemd con `LoadCredential`.

### Rotación de la master key

La master key protege las claves de firma, los secretos TOTP y las credenciales de
correo. La rotación es una operación de configuración más CLI y **no** cambia el
material de firma ni los `kid`. Sigue el runbook de
[ADR-0018](adr/0018-master-key-versioning.md):

1. Backup de PostgreSQL y de la clave actual, en ubicaciones separadas. Conserva
   ambas hasta completar la verificación y la ventana de rollback.
2. Generar la clave nueva (32 bytes aleatorios) y guardarla en el gestor de
   secretos **antes** de tocar nada.
3. Configurar:
   - `NEOID_MASTER_KEY` = clave nueva;
   - `NEOID_MASTER_KEY_VERSION` = versión anterior + 1;
   - `NEOID_MASTER_KEY_PREVIOUS` = clave anterior.
   En Docker, montar un secreto `master_key_previous` y usar
   `NEOID_MASTER_KEY_PREVIOUS_FILE`.
4. Reiniciar todas las instancias (rolling restart). El servidor escribe con la
   versión nueva y puede leer la anterior.
5. Ejecutar `neoid-server keys reencrypt`. Migra firma, TOTP y correo.
6. Ejecutar `neoid-server keys verify`. Descifra todas las filas de los tres
   almacenes, comprueba el AAD de cada propósito y falla si queda alguna en una
   versión distinta de la activa. Debe devolver 0 filas pendientes y 0 errores.
7. Retirar `NEOID_MASTER_KEY_PREVIOUS`, reiniciar y repetir `keys verify`.
   Los pares de correo sin ciphertext no necesitan clave: sus versiones no se
   tienen en cuenta y el recifrado las normaliza.
8. Archivar la clave anterior según la política de retención.

Al arrancar, `serve` comprueba las versiones y descifra una muestra de cada
almacén (un secreto TOTP, las credenciales de correo y las claves de firma). Si
la master key configurada no descifra esos datos, el proceso no abre el puerto.
Un almacén con filas en formato heredado se omite solo a sí mismo y no desactiva
el sondeo de los demás.

La verificación completa sigue siendo `keys verify`; el sondeo de arranque no
sustituye al comando antes de retirar la clave anterior.

`NEOID_MASTER_KEY_NEW[_FILE]` ya no se usa: el CLI lee la misma configuración que
el servidor. Para revertir una migración completa antes de retirar la clave
anterior, usa `keys reencrypt --target-version <anterior>`.

Perder la clave activa y la anterior antes de completar la migración destruye los
secretos TOTP y las credenciales de correo. No hay recuperación criptográfica sin
una de las dos.

## Administración

Los administradores de plataforma se declaran con `NEOID_ADMIN_IDENTITIES` (UUIDs de identidad). Solo ellos ven **Usuarios** y **Configuración** en la consola y pueden:

- Habilitar, suspender o eliminar identidades (eliminar desactiva, revoca sesiones y borra membresías).
- Mover una membresía de una organización a otra.
- Cambiar el nombre del producto y la URL del logo.

Cada acción administrativa queda en `audit_events` con actor, objetivo y request ID.

```bash
export NEOID_ADMIN_IDENTITIES=085592d9-c876-4311-93bf-d300c28982c7
docker compose up -d
```

`NEOID_ADMIN_IDENTITIES` solo siembra `platform_admins` en el primer bootstrap (marcador `platform_admin_bootstrap`); después la tabla es la fuente de verdad. Quitar un UUID de la variable no revoca el acceso. Para revocar, otro administrador debe llamar a `PUT /v1/admin/users/{id}/admin` con `{"is_admin": false}`; el efecto es inmediato. Vaciar la tabla no re-siembra la variable; para un re-seed deliberado, elimina el marcador y reinicia. Si un usuario pierde su segundo factor, otro administrador con step-up puede desactivarlo con `DELETE /v1/admin/users/{id}/mfa` o con la acción **Restablecer segundo factor** de la consola de usuarios. La desactivación, la revocación de todas las sesiones del usuario y el evento `admin.user.mfa.reset` se confirman en una sola transacción: un fallo devuelve 500 sin cambios, un usuario inexistente 404 y el auto-reset 409. El aviso por correo se envía después del commit.

## Correo saliente

NeoID envía verificación de correo, recuperación de cuenta e invitaciones por SMTP. El método y las credenciales se editan en **Configuración → Correo** y se guardan en `email_settings`; la contraseña o el refresh token se cifran con `master_key`.

### Contraseña SMTP

Modo `smtp`, servidor, puerto (`587` con STARTTLS), usuario y remitente. El remitente debe ser una dirección real: en Gmail, con verificación en dos pasos, hace falta una contraseña de aplicación.

### OAuth2 (Outlook y Microsoft 365)

Microsoft ya no acepta usuario y contraseña por SMTP en cuentas personales y retirará la autenticación básica en Exchange Online. NeoID usa `XOAUTH2` con un refresh token.

1. Registra una aplicación en Microsoft Entra ID (gratis) y habilita *Allow public client flows*.
2. Añade el permiso delegado `SMTP.Send` de *Office 365 Exchange Online*.
3. Configura el cliente y reinicia el servicio para que lo lea:

```bash
export NEOID_EMAIL_OAUTH2_CLIENT_ID=00000000-0000-0000-0000-000000000000
export NEOID_EMAIL_OAUTH2_TENANT=consumers   # o el tenant de la organización
export NEOID_EMAIL_OAUTH2_CLIENT_SECRET=...  # opcional; sin secreto es cliente público
docker compose up -d neoid
```

4. Conecta el buzón con el flujo de dispositivo:

```bash
docker compose run --rm neoid email-oauth2
```

El comando imprime una URL y un código. Al autorizar, el refresh token queda cifrado en la base; no hay que reiniciar.

5. En **Configuración → Correo** elige modo `smtp`, servidor `smtp-mail.outlook.com` (personal) o `smtp.office365.com` (Microsoft 365), y usuario y remitente iguales al buzón. Deja la contraseña vacía: el comando ya marcó el método como `oauth2` y guardar desde la consola lo conserva. Envía la prueba.

| Variable | Por defecto | Uso |
|---|---|---|
| `NEOID_EMAIL_AUTH` | `password` | `password` u `oauth2` en la configuración de respaldo |
| `NEOID_EMAIL_OAUTH2_CLIENT_ID` | vacío | Application (client) id |
| `NEOID_EMAIL_OAUTH2_TENANT` | `consumers` | Tenant de Entra ID |
| `NEOID_EMAIL_OAUTH2_CLIENT_SECRET` | vacío | Secreto del cliente; admite `_FILE` |
| `NEOID_EMAIL_OAUTH2_SCOPE` | `https://outlook.office.com/SMTP.Send offline_access` | Scopes solicitados |
| `NEOID_EMAIL_FROM_NAME` | vacío | Nombre visible del remitente en la configuración de respaldo; la consola lo guarda en `email_settings.from_name` |
| `NEOID_EMAIL_GATEWAY_TOKEN` | vacío | Token compartido del gateway interno; mínimo 32 bytes y admite `_FILE` |
| `NEOID_EMAIL_GATEWAY_TOKENS` | vacío | Tokens por servicio (`neolist=...,neodos=...`); sustituye al token compartido y admite `_FILE` |
| `NEOID_EMAIL_GATEWAY_SENDERS` | vacío | Nombres visibles por servicio (`neolist=NeoList,neodos=NeoDOS`); vacío deja solo la dirección |
| `NEOID_EMAIL_GATEWAY_RATE_LIMIT` | `60` | Envíos por servicio y minuto (`0` desactiva el límite) |

Para desconectar y volver a contraseña: guarda `auth = password` en la consola o llama a `DELETE /v1/admin/email/oauth2`; el refresh token se borra. Rotar la master key con el runbook anterior recifra el refresh token y no exige repetir el flujo; solo hay que repetirlo si se restaura un backup de una generación cuya clave ya no se posee. El detalle está en [ADR-0010](adr/0010-email-oauth2.md).

### Gateway de correo interno

Otros servicios del ecosistema pueden enviar correo transaccional con la configuración SMTP/OAuth2 que ya tiene NeoID, sin duplicar credenciales. El gateway solo acepta plantillas definidas en el servidor; no retransmite asuntos ni cuerpos arbitrarios.

- `NEOID_EMAIL_GATEWAY_TOKENS` con entradas `servicio=token` separadas por comas, o el token único `NEOID_EMAIL_GATEWAY_TOKEN` (mínimo 32 bytes; ambos admiten `_FILE`). Si no hay ninguno, la ruta responde `404`. `scripts/dev-secrets.sh` genera `deploy/secrets/mail_gateway_token` para el modo de token único.
- `NEOID_EMAIL_GATEWAY_SENDERS` con `servicio=Nombre` separadas por comas (`neolist=NeoList,neodos=NeoDOS`). El gateway usa ese nombre en el `From`; sin entrada, el correo sale solo con la dirección. El nombre nunca se acepta del cuerpo de la petición.
- Límite por defecto: 60 envíos por servicio y minuto; al superarlo responde `429`.
- `POST /v1/internal/email` con `Authorization: Bearer <token>` y cuerpo:

```json
{
  "to": "sam@example.com",
  "template": "workspace_invitation",
  "locale": "es",
  "variables": {
    "workspace": "Home",
    "inviter": "Alex",
    "code": "nlt_inv_...",
    "expires": "2026-12-11"
  }
}
```

Plantilla disponible: `workspace_invitation` (`es`/`en`). El servidor elimina caracteres de control de las variables y limita su longitud. Responde `204` al entregar, `401` con token inválido, `404` si el gateway está desactivado, `422` con plantilla o variables inválidas y `429` al superar el límite. Cada envío queda auditado como `email.gateway.sent` con el servicio y sin incluir la dirección del destinatario.

## Volúmenes

| Volumen | Contenido | Copia de seguridad |
|---|---|---|
| `neoid_db-data` | Datos de PostgreSQL | Obligatoria |
| `neoid_db-certs` | CA y certificado del servidor | Recomendada |
| `neoid_caddy-data` | Certificados y clave de la CA | Recomendada |
| `neoid_caddy-config` | Estado de Caddy | No |

Copia de seguridad:

```bash
docker compose exec -T db pg_dump -U neoid_owner -Fc neoid > neoid-$(date +%F).dump
```

Simulacro de restauración con verificación criptográfica:

```bash
NEOID_RESTORE_ALLOW=1 NEOID_RESTORE_VERIFY=1 \
  ./scripts/restore-verify.sh neoid-$(date +%F).dump
```

El simulacro restaura en una base desechable y ejecuta `neoid-server keys verify`
con la master key actual. Un backup cifrado con otra generación de clave falla el
simulacro en lugar de pasar solo por conteo de filas.

Restauración sobre una base vacía:

```bash
docker compose stop neoid
docker compose exec -T db pg_restore -U neoid -d neoid --clean --if-exists < neoid-2026-11-20.dump
docker compose start neoid
```

## Migraciones y actualización

Las migraciones son forward-only y van embebidas en el binario. Nunca se ejecutan desde `neoid serve`: el servicio `migrate` las aplica antes.

```bash
git pull
docker compose build
docker compose up -d
```

### Actualización al formato criptográfico v2

La migración `0023` añade `crypto_version`. Las filas existentes quedan en la
versión 1 (formato heredado) y el servidor las sigue leyendo, pero `keys verify`
falla hasta completar la actualización. Tras desplegar esta versión, ejecuta una
vez con la master key actual:

```bash
neoid-server keys reencrypt
neoid-server keys verify
```

El recifrado conserva la generación de la master key y solo actualiza el formato
(HKDF-SHA-256 y AAD ligado a fila). Después, la rotación normal de la master key
sigue el runbook de [ADR-0018](adr/0018-master-key-versioning.md).

Compose vuelve a ejecutar `migrate`; si una migración falla, `neoid` no arranca y `/readyz` lo refleja. Para inspeccionar el estado:

```bash
docker compose run --rm migrate
docker compose logs -f neoid
```

## Endurecimiento aplicado

- Imagen distroless: sin shell, sin gestor de paquetes.
- Usuario `nonroot` (65532) y `USER` explícito.
- `read_only: true`, `tmpfs` para `/tmp`, `cap_drop: ALL`, `no-new-privileges`.
- PostgreSQL sin puertos publicados; solo accesible en la red interna.
- `/metrics` bloqueado en el proxy. Para recolectarlo, hazlo desde la red interna:

```bash
docker compose exec proxy wget -qO- http://neoid:8080/metrics
```

## Operación

| Señal | Efecto |
|---|---|
| `SIGTERM` | Apagado ordenado: deja de aceptar conexiones y termina las peticiones en curso |
| `GET /healthz` | Viveza; no toca la base de datos |
| `GET /readyz` | Conexión a PostgreSQL y ausencia de migraciones fallidas |
| `GET /metrics` | Contadores Prometheus (desactivado o bloqueado por defecto) |
| `GET /openapi.json` | Contrato OpenAPI generado desde los handlers |

Los logs son JSON en stdout. Cada petición emite una línea `request` con `request_id`, método, ruta, estado HTTP y latencia; el mismo identificador viaja en la cabecera `x-request-id`. Un `internal error` incluye el detalle solo en el log; la respuesta al cliente nunca lo expone.

### Métricas

Expuestas hoy:

| Métrica | Tipo | Uso |
|---|---|---|
| `neoid_http_requests_total` | counter | Tráfico total |
| `neoid_http_server_errors_total` | counter | Respuestas 5xx |
| `neoid_readiness_failures_total` | counter | Fallos de `/readyz` |
| `neoid_build_info` | gauge | Versión desplegada |

Mínimas previstas para autenticación y OIDC, que se añadirán con sus hitos:

| Métrica | Etiquetas | Uso |
|---|---|---|
| `neoid_authn_attempts_total` | `result` | Detección de fuerza bruta |
| `neoid_sessions_active` | — | Sesiones vivas por instancia |
| `neoid_oidc_authorization_total` | `result` | Autorizaciones emitidas o rechazadas |
| `neoid_oidc_token_total` | `grant_type`, `result` | Canjes de token y errores |
| `neoid_oidc_jwks_requests_total` | — | Consumo de claves públicas |

Las etiquetas nunca contienen identificadores de usuario, tenant, cliente ni IP: solo valores acotados y de baja cardinalidad.

### Límites conocidos

El throttle de login, MFA y recuperación persiste en PostgreSQL (`throttle_entries`): se comparte entre réplicas y sobrevive a reinicios. No requiere Redis. Si la base no está disponible, la autenticación falla cerrada.

### Retención

### Reset de MFA de un administrador (break-glass)

Todo `platform_admin` debe tener un segundo factor. Si un administrador pierde el
dispositivo y los recovery codes, el operador puede desactivar su MFA desde el
host con acceso a la configuración y a la master key:

```bash
neoid-server admin reset-mfa <identity-id> \
  --reason "dispositivo perdido" \
  --request-id 018f4c2e-...
# o, con Compose:
docker compose run --rm neoid admin reset-mfa <identity-id> --reason "dispositivo perdido"
```

El comando desactiva el factor, borra recovery codes y challenges, revoca todas
las sesiones y escribe `admin.user.mfa.reset` con `operator=cli`, host, entorno,
motivo, `operation_id`, `result=completed`, usuario afectado, `mfa_was_enabled`
y número de sesiones revocadas en la misma transacción. `--reason` es opcional
pero recomendable; `--request-id` permite correlacionar con logs y tickets. No
envía correo; el administrador deberá inscribir un factor nuevo en el siguiente
inicio de sesión. El comando no cambia la contraseña; si el reset se debe a un
compromiso, cambia la contraseña y revisa las sesiones antes de devolver el acceso.

`NEOID_ALLOW_LEGACY_CRYPTO=1` es una ventana de gracia temporal para filas con formato cripto v1; sin ella el arranque falla. `/readyz` compara `_sqlx_migrations` con las migraciones embebidas y falla si hay pendientes o fallidas. `cleanup` purga `email_tokens` (7 días), sesiones caducadas o revocadas (7 días), challenges MFA (1 día), invitaciones (30 días), entradas de throttle sin actividad (1 día), factores TOTP desactivados (30 días) y claves de firma retiradas (30 días). La auditoría no se purga automáticamente en 0.x; su retención es una decisión del operador.

## Problemas frecuentes

| Síntoma | Causa habitual |
|---|---|
| `neoid` reinicia en bucle | `docker compose logs migrate`: migración fallida, `database_url` mal formado o certificado no válido |
| `permission denied for schema public` | El volumen se creó con el esquema anterior sin roles; `docker compose down -v` y volver a arrancar |
| `/readyz` responde 500 | PostgreSQL no está healthy o hay una migración fallida |
| Caddy no obtiene certificado | DNS sin apuntar al host, puertos 80/443 cerrados o dominio duplicado |
| `permission denied` al leer un secreto | Fichero sin permisos de lectura para el usuario 65532 |
| `neoid` no arranca y menciona `master_key` | Secreto ausente o de menos de 32 bytes en producción |
| `previous master key is not configured` | Quedan filas de la generación anterior y falta `NEOID_MASTER_KEY_PREVIOUS`; ejecuta `keys reencrypt` con ambas claves o restaura la clave anterior |
| `unsupported master key version` | `NEOID_MASTER_KEY_VERSION` no coincide con la generación de las filas; revisa la configuración antes de escribir |
| `keys verify` falla con filas pendientes | La migración se interrumpió o una instancia antigua escribió después; relanza `keys reencrypt` y repite la verificación |
| `audit verify` falla tras borrar una identidad u organización | La base se migró antes de `0024` y conserva eventos mutados; no se reparan automáticamente. Restaura el backup o abre una época de cadena con un procedimiento auditado |

## Referencias

- [Arquitectura](architecture/overview.md): runtime y límites de confianza.
- [Controles de seguridad](security/controls.md): parámetros exigibles.
- [ADR-0001](adr/0001-modular-monolith.md): monolito modular.
