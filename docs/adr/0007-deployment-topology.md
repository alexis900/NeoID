# ADR-0007: Topología de despliegue en un host con Compose

- **Estado:** Aceptado
- **Fecha:** 2026-11-20
- **Decisores:** Responsable técnico de NeoID

## Contexto

El alcance inicial es una comunidad con una instancia. Se necesita un despliegue reproducible, con TLS y sin superficie innecesaria, que quepa en un servidor y no hipoteque el futuro.

## Decisión

Un host Linux con Docker Compose y cuatro servicios:

| Servicio | Función |
|---|---|
| `db` | PostgreSQL 17, sin puertos publicados |
| `migrate` | El mismo binario con `migrate`; termina antes de arrancar el servidor |
| `neoid` | Servidor Axum, distroless, usuario 65532, rootfs de solo lectura |
| `proxy` | Caddy: TLS automático, cabeceras de seguridad, `/metrics` bloqueado |

Detalles vinculantes:

- La imagen es multi-stage y el runtime no tiene shell ni gestor de paquetes. El healthcheck lo ejecuta el propio binario.
- El servidor no migra al arrancar: las migraciones son un paso explícito y verificable.
- Los secretos se montan como ficheros y se leen con `NEOID_*_FILE`; nunca se hornean en la imagen.
- PostgreSQL solo es accesible en la red interna de Compose.
- Los puertos públicos son configurables (`NEOID_HTTP_PORT`, `NEOID_HTTPS_PORT`) para convivir con otros servicios del host.

## Alternativas consideradas

| Alternativa | Motivo de rechazo |
|---|---|
| Kubernetes desde el inicio | Coste operativo desproporcionado para una instancia |
| Nginx + certbot | Más piezas y renovación manual frente a Caddy |
| Imagen basada en Debian con shell | Superficie y herramientas innecesarias en producción |
| Migrar automáticamente al arrancar | Varias réplicas compiten y un fallo deja el servicio a medias |

## Consecuencias

- Un único host es un punto único de fallo; las copias de seguridad son obligatorias.
- Escalar horizontalmente exige sacar sesiones y rate limiting a estado compartido; se abordará en la puerta de 1.0.
- El despliegue no requiere Node ni compilador en el host: solo Docker.
- Renovar un certificado, actualizar una imagen o restaurar un backup son procedimientos documentados y probados.

## Referencias

- [Despliegue](../deployment.md)
- [Arquitectura](../architecture/overview.md)
- [ADR-0006](0006-configuration-and-secrets.md)
