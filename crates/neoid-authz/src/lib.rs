//! Permissions, roles and authorization evaluation.

pub mod catalog;
pub mod service;

pub use catalog::{
    ORGANIZATION_SYSTEM_ROLES, PERMISSIONS, PermissionDef, category, is_known,
    system_role_permissions,
};
pub use service::{AuthorizationService, AuthzError, Group, GroupMember, Role};
