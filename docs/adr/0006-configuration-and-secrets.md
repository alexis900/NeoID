# ADR-0006: Configuración validada y secretos por fichero

- **Estado:** Aceptado
- **Fecha:** 2026-11-20
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID arranca en entornos muy distintos (local, Compose, systemd, Kubernetes futuro). Una configuración incompleta o insegura no debe producir un servicio a medias. Los secretos tampoco pueden pasar por argumentos de línea de órdenes ni por variables visibles en `docker inspect`.

## Decisión

Una única estructura `Config` construida en este orden:

1. Fichero TOML (`NEOID_CONFIG`, por defecto `neoid.toml`).
2. Overrides `NEOID_*` del entorno.
3. Validación fail-fast.

Reglas:

- Cualquier variable admite el sufijo `_FILE`, cuyo valor es una ruta a un fichero; el contenido sustituye a la variable. Así se consumen Docker secrets y `LoadCredential` de systemd sin exponer valores.
- `Secret` envuelve credenciales y claves; su `Debug` imprime `Secret(***)` y los errores de validación solo indican campo y motivo.
- En `production` se exige issuer HTTPS sin query ni fragmento, cookies seguras y `master_key` de al menos 32 bytes. La URL de PostgreSQL debe ser `postgres://`.
- Los valores que pueden llegar solo del entorno, como `database.url`, son opcionales en el fichero y se validan después de aplicar overrides.

## Alternativas consideradas

| Alternativa | Motivo de rechazo |
|---|---|
| Solo variables de entorno | Difícil de documentar y revisar; sin estructura ni valores por defecto |
| Solo fichero TOML | Los secretos acaban versionados o en imágenes |
| Crate de configuración con recarga en caliente | Complejidad y semántica de reinicio parcial; no se necesita todavía |
| Validación perezosa al usar cada valor | El servicio arranca roto y falla lejos de la causa |

## Consecuencias

- Un error de configuración impide arrancar con un mensaje que nombra el campo, nunca el valor.
- Cambiar configuración requiere reiniciar el proceso; es aceptable en este despliegue.
- Las pruebas usan TOML en memoria y funciones de resolución inyectadas, sin mutar el entorno del proceso.
- La recarga dinámica queda para cuando exista una necesidad operativa real.

## Referencias

- [Despliegue](../deployment.md)
- [Desarrollo local](../development.md)
- [ADR-0007](0007-deployment-topology.md)
