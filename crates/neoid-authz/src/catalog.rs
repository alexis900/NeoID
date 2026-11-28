//! Global permission catalog and system role definitions.

/// A catalog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermissionDef {
    /// Stable key.
    pub key: &'static str,
    /// Human description.
    pub description: &'static str,
    /// `platform`, `org` or an application slug.
    pub category: &'static str,
}

/// All permissions known to NeoID.
pub const PERMISSIONS: &[PermissionDef] = &[
    PermissionDef {
        key: "platform.org.create",
        description: "Crear organizaciones",
        category: "platform",
    },
    PermissionDef {
        key: "platform.org.archive",
        description: "Archivar organizaciones",
        category: "platform",
    },
    PermissionDef {
        key: "platform.admin.manage",
        description: "Gestionar administradores de plataforma",
        category: "platform",
    },
    PermissionDef {
        key: "platform.key.rotate",
        description: "Rotar claves de firma",
        category: "platform",
    },
    PermissionDef {
        key: "platform.audit.read",
        description: "Leer la auditoría de plataforma",
        category: "platform",
    },
    PermissionDef {
        key: "org.settings.read",
        description: "Leer la configuración de la organización",
        category: "org",
    },
    PermissionDef {
        key: "org.settings.update",
        description: "Cambiar la configuración de la organización",
        category: "org",
    },
    PermissionDef {
        key: "org.member.read",
        description: "Leer miembros",
        category: "org",
    },
    PermissionDef {
        key: "org.member.invite",
        description: "Invitar miembros",
        category: "org",
    },
    PermissionDef {
        key: "org.member.update",
        description: "Actualizar miembros",
        category: "org",
    },
    PermissionDef {
        key: "org.member.remove",
        description: "Eliminar miembros",
        category: "org",
    },
    PermissionDef {
        key: "org.group.read",
        description: "Leer grupos",
        category: "org",
    },
    PermissionDef {
        key: "org.group.manage",
        description: "Gestionar grupos",
        category: "org",
    },
    PermissionDef {
        key: "org.role.read",
        description: "Leer roles",
        category: "org",
    },
    PermissionDef {
        key: "org.role.manage",
        description: "Gestionar roles",
        category: "org",
    },
    PermissionDef {
        key: "org.role.assign",
        description: "Asignar roles",
        category: "org",
    },
    PermissionDef {
        key: "org.app.read",
        description: "Leer aplicaciones",
        category: "org",
    },
    PermissionDef {
        key: "org.app.manage",
        description: "Gestionar aplicaciones",
        category: "org",
    },
    PermissionDef {
        key: "org.client.manage",
        description: "Gestionar clientes OAuth",
        category: "org",
    },
    PermissionDef {
        key: "org.session.read",
        description: "Leer sesiones",
        category: "org",
    },
    PermissionDef {
        key: "org.session.revoke",
        description: "Revocar sesiones",
        category: "org",
    },
    PermissionDef {
        key: "org.audit.read",
        description: "Leer la auditoría de la organización",
        category: "org",
    },
    PermissionDef {
        key: "org.invitation.manage",
        description: "Gestionar invitaciones",
        category: "org",
    },
];

/// Permission keys granted to a system role.
#[must_use]
pub fn system_role_permissions(key: &str) -> Option<Vec<&'static str>> {
    match key {
        "owner" => Some(
            PERMISSIONS
                .iter()
                .filter(|permission| permission.category == "org")
                .map(|permission| permission.key)
                .collect(),
        ),
        "admin" => Some(vec![
            "org.settings.read",
            "org.settings.update",
            "org.member.read",
            "org.member.invite",
            "org.member.update",
            "org.member.remove",
            "org.group.read",
            "org.group.manage",
            "org.role.read",
            "org.role.assign",
            "org.app.read",
            "org.app.manage",
            "org.client.manage",
            "org.session.read",
            "org.session.revoke",
            "org.audit.read",
            "org.invitation.manage",
        ]),
        "member" => Some(vec![
            "org.settings.read",
            "org.member.read",
            "org.group.read",
            "org.role.read",
            "org.app.read",
        ]),
        "platform_admin" => Some(
            PERMISSIONS
                .iter()
                .filter(|permission| permission.category == "platform")
                .map(|permission| permission.key)
                .collect(),
        ),
        "platform_auditor" => Some(vec!["platform.audit.read"]),
        _ => None,
    }
}

/// System role keys created per organization.
pub const ORGANIZATION_SYSTEM_ROLES: &[(&str, &str, &str)] = &[
    ("owner", "Owner", "Control total de la organización"),
    (
        "admin",
        "Administrator",
        "Gestión diaria de miembros, grupos y aplicaciones",
    ),
    (
        "member",
        "Member",
        "Acceso de lectura y gestión de sus propias sesiones",
    ),
];

/// Whether a key belongs to the catalog.
#[must_use]
pub fn is_known(key: &str) -> bool {
    PERMISSIONS.iter().any(|permission| permission.key == key)
}

/// Category of a known permission.
#[must_use]
pub fn category(key: &str) -> Option<&'static str> {
    PERMISSIONS
        .iter()
        .find(|permission| permission.key == key)
        .map(|permission| permission.category)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{PERMISSIONS, is_known, system_role_permissions};

    #[test]
    fn keys_are_unique_and_namespaced() {
        let mut keys = BTreeSet::new();
        for permission in PERMISSIONS {
            assert!(keys.insert(permission.key), "duplicate {}", permission.key);
            assert!(permission.key.contains('.'), "{}", permission.key);
        }
    }

    #[test]
    fn system_roles_only_grant_known_permissions() {
        for role in [
            "owner",
            "admin",
            "member",
            "platform_admin",
            "platform_auditor",
        ] {
            for permission in system_role_permissions(role).expect("role") {
                assert!(is_known(permission), "{role}: {permission}");
            }
        }
        assert!(system_role_permissions("owner").expect("owner").len() >= 18);
    }
}
