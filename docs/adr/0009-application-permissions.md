# ADR-0009: Permisos por aplicación

- **Estado:** Aceptado — implementación en M5/M6; enmendado el 2026-12-10 (claim `permissions` y scope `neoid.permissions`)
- **Fecha:** 2026-11-26
- **Decisores:** Responsable técnico de NeoID

## Contexto

NeoID federa aplicaciones del ecosistema Neo mediante OpenID Connect y OAuth 2.0. El modelo de datos ya define un catálogo global de `permissions`, roles por organización, `scopes` OAuth y políticas de acceso por aplicación, pero no declara qué permisos pertenecen a cada aplicación ni cómo se filtran al emitir un token.

Sin esa frontera, una aplicación podría solicitar permisos de otra, el token crecería con permisos irrelevantes y la consola no podría explicar qué concede cada aplicación.

NeoDNS es el primer caso de uso: gestiona zonas y registros DNS y necesita un catálogo propio de permisos, separado de los permisos de organización y de plataforma.

## Decisión

1. **Catálogo global con namespace por aplicación.** Los permisos siguen viviendo en `permissions`. Los permisos de una aplicación usan la forma `<app>.<resource>.<action>` y su `category` es el slug de la aplicación. Los permisos de plataforma y organización conservan sus namespaces actuales (`platform.*`, `org.*`).

2. **Declaración explícita.** Una nueva tabla `application_permissions (application_id, permission_key)` declara el catálogo que consume cada aplicación. Una aplicación solo puede declarar claves que empiecen por `<application.slug>.`.

3. **Scopes 1:1 con permisos de aplicación.** Cada permiso de aplicación se expone como un scope OAuth con la misma clave. Los scopes estándar (`openid`, `profile`, `email`, `offline_access`, `neoid.roles`, `neoid.permissions`) no son permisos y se mantienen separados. Si en el futuro un scope agrupa varios permisos, se añadirá una tabla de mapeo mediante otro ADR.

4. **Roles de organización, no roles por aplicación.** Los roles siguen siendo de organización. Un rol como `neodns-editor` concede permisos de NeoDNS mediante `role_permissions`. Esto evita un segundo motor de autorización y conserva las reglas de no amplificación y último owner.

5. **Evaluación efectiva.** Para un cliente y una organización, los permisos efectivos son la intersección de:
   - los permisos concedidos a la identidad por sus roles y grupos activos;
   - los permisos declarados por la aplicación en `application_permissions`;
   - los scopes permitidos al cliente en `client_allowed_scopes`;
   - los scopes solicitados y consentidos en la authorization request.

6. **Claim `permissions`.** El access token incluye `scope` con los scopes concedidos. Si el cliente solicita el scope `neoid.permissions`, el token incluye además un claim `permissions` con la lista de claves efectivas de esa aplicación. El claim nunca incluye permisos de organización ni de otras aplicaciones.

7. **Política de acceso.** `applications.access_policy` decide quién puede obtener un token (`open`, `members`, `groups`, `roles`). Para NeoDNS se usa `roles`: solo los miembros con algún rol de NeoDNS pueden completar la autorización. Los permisos finos se evalúan después.

8. **Slug global e inmutable.** El slug de una aplicación es único en toda la instancia e inmutable una vez creada porque forma parte de las claves de permiso y de los scopes. Renombrarlo exige una migración coordinada y un ADR. Si en el futuro dos organizaciones necesitan el mismo slug con catálogos distintos, se añadirá un `permission_namespace` global mediante otro ADR.

9. **Auditoría.** La creación de aplicaciones, la declaración de permisos, la concesión de roles con permisos de aplicación y las denegaciones de acceso se registran en `audit_events` con actor, aplicación, organización y request ID.

## Modelo de datos

```text
applications
  id, organization_id, slug, name, description, status, access_policy, created_at

application_permissions
  application_id -> applications.id
  permission_key -> permissions.key
  PRIMARY KEY (application_id, permission_key)

permissions
  key, description, category
  -- category = application.slug para permisos de aplicación

scopes
  key, description, claims
  -- key = permission_key para scopes de aplicación
```

Invariantes:

1. `application_permissions.permission_key` debe existir en `permissions`.
2. La clave debe empezar por `<application.slug>.`; el servicio de aplicaciones lo valida y la migración añadirá la comprobación equivalente en base de datos (trigger o restricción compuesta).
3. Un cliente solo puede solicitar scopes de `client_allowed_scopes`.
4. Un permiso de aplicación no se concede si no está en `application_permissions`.
5. Los permisos de aplicación no se asignan a roles de plataforma.
6. El último owner de la organización sigue protegido aunque tenga permisos de aplicación.

## Enmienda 2026-12-10: activación del claim `permissions`

La redacción original del punto 5 y del punto 6 no fijaba cómo se combinan `neoid.permissions` y los scopes de permiso individuales, y la implementación solo incluía los permisos cuyo scope se había pedido de forma explícita. Un cliente que seguía este ADR y el [perfil OIDC](../security/oidc-profile.md) recibía `permissions: []` y denegaba operaciones legítimas.

Precisión vigente:

1. `neoid.permissions` es un scope estándar que **activa el claim**; no es un permiso de aplicación ni se filtra por `application_permissions`.
2. Si el cliente solicita `neoid.permissions`, el claim contiene **todas** las claves efectivas de la aplicación: la intersección de los permisos concedidos por roles y grupos activos, los declarados en `application_permissions` y los permitidos al cliente en `client_allowed_scopes`. No hace falta pedir además cada scope de permiso.
3. Si el cliente no solicita `neoid.permissions`, se mantiene el comportamiento anterior: el claim solo incluye las claves cuyo scope se pidió explícitamente (y que el cliente tiene permitidas). Así ningún cliente actual pierde ni gana permisos por este cambio.
4. En ambos modos el claim sigue limitado a la aplicación solicitante y nunca incluye permisos de organización ni de otras aplicaciones.

El punto 5 se lee con esta precisión: "los scopes solicitados" condiciona el claim solo cuando falta `neoid.permissions`, no el conjunto efectivo que ese scope representa.

## Consecuencias

- La consola puede agrupar permisos por aplicación y explicar qué concede cada rol.
- NeoDNS puede validar el token offline y usar `scope` o `permissions` sin consultar NeoID en cada petición.
- El token solo contiene permisos de la aplicación solicitante; no se filtran permisos de otras aplicaciones.
- Un cambio de permisos no invalida tokens ya emitidos: se aplica en la siguiente emisión o refresh. El TTL de acceso es de 10 minutos.
- El catálogo de permisos debe mantenerse pequeño; si crece demasiado, se agrupará en scopes y se añadirá el mapeo correspondiente.
- Un slug de aplicación mal elegido es costoso de cambiar; se revisa antes de crear la aplicación.
- La unicidad global del slug evita colisiones de permisos entre organizaciones, a costa de no poder reutilizar el mismo slug para catálogos distintos.

## Alternativas consideradas

| Alternativa | Motivo de no adoptar |
|---|---|
| Usar solo `scope` y que cada aplicación traduzca scopes a permisos | Menos explícito; la consola no conoce el catálogo real y es fácil que dos aplicaciones interpreten el mismo scope de forma distinta |
| Crear un catálogo de permisos independiente por aplicación, sin `permissions` global | Duplica el motor de roles, la no amplificación y la auditoría |
| Roles propios de cada aplicación | Introduce un segundo modelo de autorización y complica la coherencia de ámbito |
| Prefijar los permisos con la organización | Impide reutilizar el catálogo entre organizaciones y no aporta aislamiento (las concesiones ya son por membresía) |
| Incluir todos los permisos de la organización en el token | Filtra información innecesaria y agranda el token |

## Riesgo aceptado: espacio de nombres global

El slug de aplicación, el `client_id` y las claves de permiso son únicos en toda la instancia. Es
deliberado: los permisos viven en un catálogo global y cada permiso es a la vez un scope OAuth. El
coste es que un administrador de otra organización puede deducir que un slug existe (409) o
reservarlo.

Controles compensatorios: crear o modificar aplicaciones exige `org.app.manage` y step-up de la
sesión; toda mutación se audita; el slug es inmutable y solo se muestra a su organización en la
consola. El impacto es informativo (nombres de producto) y de disponibilidad para un tenant que
comparta nombre con otro.

Cambiar a unicidad por organización exige un namespace de permisos por aplicación (por ejemplo,
`<application_id>.<resource>`), migrar catálogo, scopes y clientes existentes, y un ADR nuevo. No se
hace en 0.x.

## Referencias

- Issue [#72](https://github.com/alexis900/NeoID/issues/72)
- Issue [#203](https://github.com/alexis900/NeoID/issues/203) — activación del claim `permissions` con `neoid.permissions`
- [Integración de NeoDNS](../applications/neodns.md)
- [Modelo de datos](../architecture/data-model.md)
- [Perfil OIDC](../security/oidc-profile.md)
- [ADR-0002](0002-multi-tenancy.md)
- [ADR-0004](0004-oidc-provider.md)
