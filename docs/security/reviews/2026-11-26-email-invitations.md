# Revisión AppSec — correo, invitaciones y organización activa

**Fecha:** 2026-11-26
**Alcance:** incremento de correo saliente, invitaciones y cambio de organización para 0.2.2.
**Resultado:** apto para release con riesgos residuales aceptados y seguimiento anotado.

## Activos y límites de confianza

- Credenciales SMTP y `master_key`.
- Tokens de invitación y de verificación/restablecimiento.
- Correo verificado de cada identidad y pertenencia a organizaciones.
- Sesión autenticada y organización activa.

## Controles verificados

| Control | Evidencia |
|---|---|
| Configuración de correo solo para administradores | `require_admin` en `GET/PUT /v1/admin/email` y `POST /v1/admin/email/test`; test negativo devuelve 403. |
| Contraseña SMTP cifrada en reposo | AES-256-GCM con nonce aleatorio; la API solo expone `password_configured`. |
| Sin secretos en respuestas ni logs | Los errores SMTP se registran sin credenciales y la API devuelve `internal error`. |
| Tokens de invitación robustos | 256 bits del CSPRNG, hash SHA-256 en base de datos, un solo uso y caducidad. |
| Aceptación ligada a la identidad | Exige correo verificado coincidente; pruebas de correo distinto y replay. |
| Cambio de organización autorizado | `resolve_tenant` comprueba membresía activa y audita la denegación; test de organización ajena. |
| Token fuera de la URL persistida | La consola elimina `?invite=` con `history.replaceState` tras leerlo. |
| Rutas de correo local sin traversal | Nombre de archivo generado con UUID y correo saneado a caracteres alfanuméricos. |
| Auditoría de cambios sensibles | `admin.email.update` registra actor, recurso y request id. |
| Timeout de red | Envío SMTP limitado a 15 segundos. |
| Configuración falla cerrada | `validate` rechaza host, puerto o remitente inválidos antes de guardar, en lugar de caer silenciosamente en descarte. |

## Riesgos residuales

| Riesgo | Severidad | Estado |
|---|---|---|
| El envío SMTP es síncrono dentro de la petición; un servidor lento ocupa un worker hasta el timeout. | Baja | Aceptado para 0.2.2; mover a cola con `spawn_blocking` en M4. |
| La clave AES se deriva con SHA-256 del `master_key` en lugar de HKDF con contexto. | Baja | Mitigado: el formato v2 usa HKDF-SHA-256 y AAD de columna; v1 solo se conserva hasta ejecutar `keys reencrypt`. Ver [ADR-0018](../../adr/0018-master-key-versioning.md). |
| El host SMTP lo elige un administrador y permite conexiones a la red interna. | Baja | Aceptado; solo administradores de plataforma. Aplicar política de egreso en despliegue. |
| La consulta pública de invitación no tiene rate limiting dedicado. | Baja | Aceptado; el token de 256 bits hace inviable la fuerza bruta. |
| `Cache-Control: no-store` depende de Caddy, no de la aplicación. | Baja | Aceptado; añadir cabecera en la API como defensa en profundidad. |

## Pruebas negativas añadidas

- Usuario no administrador: 403 en lectura, actualización y prueba de correo.
- Cambio a una organización sin membresía activa: rechazado.
- Aceptación de invitación con otra identidad: rechazada.
- Reutilización del mismo token: rechazada.
