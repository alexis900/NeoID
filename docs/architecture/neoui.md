# NeoUI

NeoUI es la biblioteca de interfaz compartida del ecosistema Neo. Es código de build-time, nunca un servicio. No conoce rutas, API, autenticación, autorización, persistencia ni textos traducidos.

Este documento define la arquitectura objetivo de la reescritura desde cero. El 0.1.0 anterior queda archivado como referencia, no como dependencia.

## Paquetes

```text
neoui/
  packages/
    tokens/        @neoui/tokens — variables CSS y contrato TypeScript
    react/         @neoui/react  — componentes React y estilos
    icons/         @neoui/icons  — solo si NeoID lo necesita
  apps/docs/       Catálogo, ejemplos y pruebas visuales
```

`tokens` se separa de `react` para que el límite sea explícito: tokens no es un paquete de componentes y no depende de React.

## Tokens

Tres capas:

| Capa | Prefijo | Consumo |
|---|---|---|
| Primitivos | `--neo-primitive-*` | Privado de NeoUI |
| Semánticos | `--neo-color-*`, `--neo-surface-*`, `--neo-text-*`, `--neo-border-*` | Contrato estable para aplicaciones |
| Componente | `--neo-button-*`, `--neo-table-*` | Ajuste local |

- Tema claro/oscuro con `data-theme` en `<html>`.
- Densidad con `data-density="comfortable|compact"`.
- `color-scheme` para controles nativos y `prefers-reduced-motion`.
- La preferencia de tema la persiste la aplicación; NeoUI no escribe en `localStorage`.
- Un test de contrato garantiza que todo token declarado en TypeScript existe en CSS y viceversa.

## Componentes de 0.1.0

| Grupo | Componentes |
|---|---|
| Layout | `AppShell`, `Sidebar`, `Header`, `PageHeader`, `Card`, `Stack`, `Grid` |
| Formularios | `Button`, `IconButton`, `TextField`, `TextArea`, `Select`, `Checkbox`, `RadioGroup`, `Switch`, `SearchField`, `PasswordField`, `Fieldset`, `FormActions` |
| Datos | `Table`, `DataTable`, `Pagination`, `Badge`, `Tag`, `Avatar`, `DescriptionList`, `Breadcrumb`, `Tabs` |
| Feedback | `Alert`, `Toast`, `Dialog`, `ConfirmDialog`, `Drawer`, `Tooltip`, `Spinner`, `Skeleton`, `Progress` |
| Navegación | `Menu`, `Dropdown` |
| Utilidad | `VisuallyHidden`, `SkipLink` |

Fuera de 0.1.0: date pickers, editores ricos, gráficos, tablas virtualizadas, i18n e iconos completos. Se añaden solo con una necesidad real de NeoID.

## Contrato de componentes

- Estado relevante controlado: `open`, `sort`, `selected`, `activeId`.
- Sin dependencia de router, fetching, formularios de negocio ni i18n.
- Composición por slots, no configuración masiva.
- Accesibilidad: roles y nombres ARIA, foco gestionado, teclado completo, `aria-live` en notificaciones.
- Clases CSS `neo-*`; sin CSS-in-JS.
- Toda copia visible llega por props.

### AppShell

`AppShell` recibe `header`, `sidebar`, `status` y `children`. La aplicación decide rutas, elemento activo y contenido. En viewport pequeño, la navegación se convierte en drawer con foco atrapado y cierre por `Escape`.

### Table y DataTable

`Table` es semántica y controlada. `DataTable` compone toolbar, estados de carga/vacío/error y paginación. No conoce el origen de datos ni hace fetch.

## Accesibilidad

- Contraste AA en ambos temas.
- Foco visible y orden lógico.
- Navegación completa por teclado.
- `aria-sort`, `aria-selected`, `aria-live` donde corresponda.
- Pruebas automatizadas con axe (sin violaciones críticas ni serias) y pruebas de teclado con Playwright.

## Pruebas

- Vitest + React Testing Library para comportamiento y estados.
- axe para accesibilidad estática y de interacción.
- Playwright para teclado, foco y regresión visual en claro/oscuro/compacto.
- Catálogo con ejemplos y notas de uso.

## Versionado

- 0.1.0: primera rebanada vertical.
- Cambios incompatibles: 0.x.0.
- 1.0.0 cuando NeoID 1.0 esté servido y la API esté estabilizada.
- CHANGELOG propio y tags revisados.

## Consumo desde NeoID

- Submódulo `web/vendor/neoui` fijado a un tag.
- Compilación desde fuente con `tsc -b` dentro del build del frontend.
- Actualización mediante PR propio con pruebas visuales.
- Nunca se edita el código de NeoUI desde NeoID.

## Anti-duplicación

NeoID no declara primitivas propias (`Button`, `Table`, `Dialog`, `Toast`, campos). Los compuestos de negocio (`MemberTable`, `RoleEditor`) viven en `features/` y componen NeoUI.

Si un patrón aparece en dos pantallas, se propone a NeoUI con una issue. La regla se apoya en revisión de código y, cuando sea viable, en una regla ESLint que restrinja elementos nativos fuera de `vendor/neoui`.

## Arranque

1. Etiquetar el estado actual como `archive/0.1.0`.
2. Rama `rewrite/0.1.0` en el repositorio de NeoUI.
3. Implementar tokens + AppShell + formularios + Table + Dialog + Toast.
4. Publicar tag 0.1.0 y consumir desde NeoID en M2.
