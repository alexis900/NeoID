# Changelog

Todos los cambios relevantes de NeoID se documentan aquí.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el versionado descrito en [ADR-0005](docs/adr/0005-versioning-and-release.md).

## [Unreleased]

### Added

- Arquitectura modular, modelo de datos, análisis de seguridad y perfil OIDC.
- Roadmap por hitos con criterios de aceptación verificables.
- ADRs fundacionales y registro de decisiones pendientes.
- Guía de repositorio para agentes y personas colaboradoras.
- Workspace Cargo con los doce crates del monolito modular y toolchain fijada en Rust 1.90.
- `cargo xtask check-arch`: límites de módulos y ciclos verificados contra `cargo metadata`.
- CI de backend, arquitectura, dependencias y Conventional Commits.
