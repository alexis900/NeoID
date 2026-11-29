# Modelo de amenazas

## Activos

| Activo | Impacto si se compromete |
|---|---|
| Credenciales y factores MFA | Suplantación de cualquier identidad |
| Sesiones y refresh tokens | Acceso persistente a cuentas y aplicaciones |
| Claves de firma | Emisión de tokens falsos aceptados por las aplicaciones |
| Secretos de clientes | Suplantación de aplicaciones ante NeoID |
| Datos de organización | Fuga entre tenants y pérdida de confianza |
| Auditoría | Pérdida de trazabilidad y capacidad forense |
| Disponibilidad | Bloqueo de acceso a todo el ecosistema |

## Actores

- **Identidad final:** usuario legítimo de una o varias organizaciones.
- **Administrador de organización:** gestiona miembros, grupos, roles y aplicaciones de su organización.
- **Administrador de plataforma:** opera organizaciones y claves.
- **Desarrollador de aplicación:** configura clientes OAuth y consume tokens.
- **Atacante externo:** sin cuenta o con cuenta de baja confianza.
- **Atacante interno:** miembro o administrador que intenta exceder su ámbito.
- **Proceso comprometido:** dependencia, imagen o secreto filtrado.

## Fronteras de confianza

```text
Internet
  │
  ▼
Proxy TLS  ── confianza limitada: solo cabeceras reenviadas declaradas
  │
  ▼
NeoID (Axum)
  ├── sesión de consola / SSO
  ├── credenciales de cliente OAuth
  └── dominio y autorización
        │
        ▼
PostgreSQL  ── red privada, sin exposición pública
```

## Amenazas y controles

| Amenaza | Vector | Control | Residual |
|---|---|---|---|
| Credential stuffing | Login masivo | Argon2id, rate limit por cuenta e IP, backoff, bloqueo temporal | Ataque distribuido lento; se mitiga con detección y notificación |
| Enumeración de usuarios | Login, registro, recuperación | Errores genéricos, tiempos equiparables, verificación dummy | Timing de red variable |
| Fuerza bruta de contraseña | Login | Longitud mínima, throttle, step-up, notificación | Contraseñas débiles permitidas por política mínima |
| Phishing | Credenciales | TOTP, educación, dominio estable, CSP | TOTP no resiste phishing en tiempo real; passkeys futuro |
| Robo de sesión | XSS, malware, red | Cookie `__Host-`, HttpOnly, Secure, SameSite, rotación, revocación | Endpoint comprometido |
| CSRF | Consola con cookie | Doble envío, `Origin`, `Sec-Fetch-Site`, SameSite | Navegadores antiguos |
| XSS | Consola y consentimiento | React, CSP estricta, sin HTML dinámico | Dependencia comprometida |
| Intercepción de código | Redirect manipulado | PKCE S256, código de un uso, 60 s, binding estricto | Cliente mal implementado |
| Open redirect | `redirect_uri` | Coincidencia exacta, HTTPS salvo loopback, sin fragmentos | Errores de configuración del cliente |
| Reutilización de refresh | Robo de token | Rotación, familia, revocación total, auditoría | Ventana hasta detección |
| Token de acceso robado | Red del cliente | TTL 10 min, `aud` estricto, denylist `jti` | Uso dentro del TTL |
| Escalada de privilegios | Roles y grupos | Permisos en backend, no amplificación, step-up, último owner | Error de implementación; matriz de tests |
| IDOR cross-tenant | IDs en rutas | `TenantScope`, FKs compuestas, 404 uniforme, tests | Consulta nueva sin test |
| Bypass de política MFA por tenant | Membresía o política añadida tras el login | Política evaluada en cada operación de tenant y OIDC, no solo en el login; el cambio de organización no persiste el destino sin step-up | Sesión ya emitida si se desactiva la comprobación en una ruta nueva |
| Herencia de step-up | Token robado y rotación concurrente | Step-up y rotación en un compare-and-swap sobre el token presentado | Ventana si el atacante usa el token antes de la rotación |
| Insider admin | Consola | Auditoría inmutable, separación de roles, step-up, revisión | Administrador de plataforma es root por diseño |
| Robo de claves | Disco, backup | AES-256-GCM, HKDF-SHA-256, AAD ligado a fila, generaciones por fila, rotación verificada y permisos restringidos | Compromiso del host |
| Borrado de entidad auditada | Identidad u organización eliminada | Referencias históricas sin FK mutable; el borrado no altera el evento ni la cadena | Manipulación por el owner de la base |
| Fuga en logs | Errores y tracing | Redacción, `secrecy`, sin PII innecesaria | Logs de proxy mal configurados |
| Supply chain | Dependencias e imagen | Lockfiles, `cargo-deny`, `cargo-audit`, imagen mínima, SBOM | Vulnerabilidad desconocida |
| Denegación de servicio | Endpoints costosos | Límites de cuerpo, rate limit, Argon2 calibrado, timeouts | Ataque volumétrico; mitiga el proxy |
| Abuso de recuperación | Email comprometido | Token de un uso, 30 min, revocación de sesiones, notificación | Compromiso del buzón |
| Replay TOTP | Código observado | Ventana ±1, `last_used_step`, rate limit | Código válido dentro de la ventana |

## Casos de abuso prioritarios

1. **Miembro de la organización A intenta leer un recurso de B cambiando el UUID.** Debe recibir 404, sin distinción de existencia, y generar `denied`.
2. **Administrador de organización intenta asignarse `platform_admin`.** Debe rechazarse por ámbito y por no amplificación.
3. **Cliente público sin PKCE intenta canjear un código.** Debe rechazarse.
4. **Atacante reutiliza un refresh token rotado.** Debe revocarse toda la familia y cerrarse la sesión.
5. **Aplicación registrada con `redirect_uri` que apunta a otro dominio.** No debe poder registrarse; la validación es exacta y HTTPS.
6. **Administrador despedido conserva una sesión.** La revocación debe invalidar refresh y acceso en la siguiente petición.
7. **Atacante con acceso a la base de datos intenta usar hashes.** Argon2id y claves cifradas con master key externa lo impiden.
8. **Se modifica una fila de auditoría.** La cadena de hashes detecta la manipulación.

## Riesgos residuales aceptados

- TOTP no es resistente a phishing en tiempo real; passkeys queda como evolución posterior a 1.0.
- El administrador de plataforma puede operar sobre cualquier organización; se
  compensa con auditoría y step-up. **Decisión aplicada:** toda cuenta
  `platform_admin` debe tener un factor. Sin factor, la sesión queda limitada a
  inscripción, sesión y logout; con factor y `aal=1`, a step-up. La puerta se
  aplica también a OIDC (authorize, canje, refresh y UserInfo), cambio de
  organización y guard de permisos. El break-glass es
  `neoid-server admin reset-mfa <identity>`, auditado con host, entorno, motivo,
  `operation_id` y resultado, y con acceso al host y a la master key.
- `NEOID_ADMIN_IDENTITIES` solo siembra `platform_admins` en el primer bootstrap
  (marcador `platform_admin_bootstrap`). Una vez existe el marcador, la tabla es
  la fuente de verdad y la retirada por API es efectiva sin reiniciar. Vaciar la
  tabla no re-siembra la variable; el re-seed exige borrar el marcador de forma
  deliberada.
- La inscripción de TOTP exige la contraseña actual además de la cookie: una
  cookie robada por sí sola no permite registrar un factor. Si la contraseña
  también está comprometida, MFA no puede impedir que el atacante inscriba su
  propio factor; el break-glass debe acompañarse de un cambio de contraseña y
  de la revisión de la cuenta. Es un límite del modelo contraseña + TOTP, no un
  bypass de la puerta.
- MFA es opcional para usuarios no administradores salvo que su organización active `mfa_required`. Desactivar MFA revoca todas las sesiones del usuario en la misma transacción;
  ya no quedan sesiones `aal=2` vivas tras la desactivación. Si alguna
  organización activa exige MFA, el usuario deberá volver a inscribir un factor
  antes de operar en ella.
- Login, `verify_mfa`, cambio de contraseña, reautenticación de contraseña y
  reset/desactivación de MFA serializan por identidad. Un login que ya verificó
  la contraseña anterior no puede crear una sesión después del barrido de
  `change_password`; una ráfaga de reautenticación no supera el throttle.
- La auditoría de emisión de tokens/código, consentimiento, login/MFA y cambios de
  contraseña/estado falla cerrada. Las denegaciones y revocaciones registran el
  error sin deshacer la protección ya aplicada.
- La rotación de refresh usa un `UPDATE` condicional: dos refresh concurrentes
  solo rotan una vez; un reintento dentro de 2 s se rechaza sin cerrar la sesión
  y una reutilización posterior revoca la familia. Un fallo al emitir el token
  nuevo revoca la familia y obliga a reautorizar; la sesión se revalida antes de
  devolver los tokens.
- Un cambio de organización no revoca access tokens ni familias de refresh OIDC
  ya emitidos para el tenant anterior; siguen vigentes hasta su expiración.
- Los access tokens son JWT validables offline hasta su `exp` (10 min por
  defecto). UserInfo comprueba revocación, sesión y política, pero un recurso
  que solo valide la firma no ve una revocación previa; para tiempo real debe
  usar introspección o UserInfo. Es una propiedad del modelo JWT, no una puerta
  de MFA. `auth_time` usa `sessions.last_authenticated_at` y se recalcula en el
  canje y el refresh.
- La aplicación es un único proceso en 0.x; la alta disponibilidad no forma parte del alcance.
- El throttle persiste en PostgreSQL y se comparte entre réplicas; si la base no está disponible, la autenticación falla cerrada.
- La verificación de email depende del proveedor SMTP configurado.
- El aislamiento se garantiza en aplicación; RLS se evaluará como endurecimiento antes de 1.0.

## Revisión

La revisión de cierre de M7 está en [m7-security-review-2026-11](../audits/m7-security-review-2026-11.md).


El modelo se revisa en cada hito que cambie la superficie de ataque (M3, M6, M7) y antes de 1.0. Cualquier amenaza nueva debe añadirse con su control y test asociado.
