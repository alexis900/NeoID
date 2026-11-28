# NeoID web

Consola de NeoID sobre NeoUI 0.1.

- React 19 + TypeScript + Vite.
- NeoUI se consume como submódulo en `vendor/neoui`, fijado al tag `0.1.7`; no se copian componentes.
- El cliente HTTP real vive en `src/api/http.ts`; `src/api/mock.ts` solo se usa en pruebas visuales cuando `VITE_API_MODE` no es `http`. La autorización real vive en el backend.
- Sin router: la organización activa es estado de la aplicación.

## Estructura

```text
src/
├── App.tsx                 # Providers globales y arranque
├── auth/                   # Login en dos pasos, verificación, invitaciones y Gate
├── layout/Shell.tsx        # Navegación, organizaciones y cabecera
├── organizations/          # Miembros, invitaciones, grupos y roles
├── account/                # Preferencias, contraseña y MFA
├── admin/                  # Usuarios y configuración de plataforma
└── api/                    # Contrato TypeScript, cliente HTTP y mock
```

Cada dominio compone `@neoui/react`; no se duplican primitivas de interfaz.

```bash
git submodule update --init --recursive
pnpm install --frozen-lockfile
pnpm dev
pnpm build
pnpm test
```

### CI

El job `web` necesita leer el submódulo privado. Actívalo con la variable de repositorio `NEOUI_SUBMODULE_CI=true` y un secreto `NEOUI_READ_TOKEN` con permiso de lectura sobre NeoUI. Sin ambos, el job se omite y la verificación se hace en local.

`pnpm test` renderiza la consola en jsdom y ejecuta axe (sin violaciones críticas ni serias) además de comprobar los estados de carga, error y vacío.

## Marca

El login usa `web/src/Brand.tsx`: marca vectorial y wordmark `NeoID`. El componente acepta `markSrc` y `productName` como punto de extensión para que, en el futuro, un administrador pueda sustituir el logo sin tocar el resto de la consola. El favicon vive en `web/public/favicon.svg`.

## Licencia

La consola forma parte de NeoID y se distribuye bajo Apache-2.0. NeoUI, en `vendor/neoui`, también se distribuye bajo Apache-2.0 desde 0.1.7. Ver [ADR-0012](../docs/adr/0012-apache-2.0-license.md).
