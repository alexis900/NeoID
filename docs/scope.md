# Alcance

NeoID es un sistema de gestión de identidades y acceso para comunidades y aplicaciones independientes del ecosistema Neo.

## Dentro del alcance

- Identidades globales reutilizables entre organizaciones.
- Usuarios y autoservicio de cuenta.
- Organizaciones y aislamiento entre ellas.
- Membresías e invitaciones.
- Grupos y composición de grupos.
- Roles y permisos globales, organizativos y por aplicación.
- Aplicaciones y clientes OAuth.
- Autenticación con contraseña y sesiones.
- Tokens de acceso y refresco.
- OpenID Connect y OAuth 2.0 (Authorization Code + PKCE).
- MFA con TOTP y códigos de recuperación.
- Auditoría de acciones sensibles.
- Consola de administración y consola de cuenta.
- Despliegue con Docker y instalación en Linux.

## Fuera del alcance

Estas capacidades **no forman parte** de la implementación actual y no deben condicionar el diseño:

- Ser servidor LDAP o implementar el protocolo LDAP. Una pasarela de solo lectura hacia directorios externos está prevista **después de 1.0** (ver [roadmap](roadmap.md)).
- Kerberos y KDC.
- Controlador de dominio.
- Compatibilidad con Active Directory.
- Unión de equipos Windows a dominios.
- Group Policy, Netlogon y servicios equivalentes.
- Sincronización con directorios externos.
- SAML, SCIM y registro dinámico de clientes.
- Passkeys/WebAuthn (evaluable después de 1.0).
- Federación con proveedores sociales.
- Microservicios, colas externas y multi-región.

## Por qué

El directorio es nativo de NeoID y su modelo se centra en identidades, membresías y aplicaciones, no en objetos de dominio Windows. Añadir LDAP o AD introduciría conceptos (DN, OU, equipos, GPO) que no aportan al objetivo y multiplicarían la superficie de seguridad.

## Ampliaciones futuras

Cualquier ampliación debe:

1. Abrir una propuesta con caso de uso y coste operativo.
2. Evaluarse como proyecto o adaptador separado, sin contaminar el núcleo.
3. Demostrar que no degrada aislamiento, auditoría ni simplicidad de despliegue.

Una futura pasarela LDAP sería un adaptador de solo lectura sobre NeoID, nunca el modelo de datos principal. Está registrada como integración posterior a 1.0 en el [roadmap](roadmap.md) y en la decisión D15.
