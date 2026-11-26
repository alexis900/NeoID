import { createContext, useContext, type ReactNode } from 'react';

const en: Record<string, string> = {
  'Usuarios': 'Users',
  'Mi cuenta': 'My account',
  'Cambiar contraseña': 'Change password',
  'Contraseña actual': 'Current password',
  'Nueva contraseña': 'New password',
  'Contraseña actualizada': 'Password updated',
  'No se pudo cambiar la contraseña': 'Could not change the password',
  'Preferencias guardadas': 'Preferences saved',
  'Tema e idioma de tu cuenta.': 'Theme and language for your account.',
  'Sistema': 'System',
  'Claro': 'Light',
  'Oscuro': 'Dark',
  'Configuración': 'Settings',
  'Administración': 'Administration',
  'Organizaciones': 'Organizations',
  'Organización': 'Organization',
  'Cerrar sesión': 'Sign out',
  'Cambiar tema': 'Change theme',
  'Cambiar a modo oscuro': 'Switch to dark mode',
  'Cambiar a modo claro': 'Switch to light mode',
  'Cuenta de usuario': 'User account',
  'Abrir navegación': 'Open navigation',
  'Cerrar navegación': 'Close navigation',
  'Navegación principal': 'Main navigation',
  'Saltar al contenido': 'Skip to content',
  'Cerrar notificación': 'Dismiss notification',
  'Notificaciones': 'Notifications',
  'Comprobando sesión': 'Checking session',
  'Cargando miembros': 'Loading members',
  'Cargando invitaciones': 'Loading invitations',
  'Iniciar sesión': 'Sign in',
  'Recuperar cuenta': 'Recover account',
  'Accede a la consola de NeoID con tu cuenta.': 'Sign in to the NeoID console with your account.',
  'Correo electrónico': 'Email',
  'Contraseña': 'Password',
  'Contraseña inicial': 'Initial password',
  'Token de recuperación': 'Recovery token',
  'Déjalo vacío para solicitar uno nuevo.': 'Leave it empty to request a new one.',
  'Entrar': 'Sign in',
  'Continuar': 'Continue',
  'He olvidado mi contraseña': 'Forgot my password',
  'Volver al inicio de sesión': 'Back to sign in',
  'Enviando': 'Sending',
  'Error': 'Error',
  'Hecho': 'Done',
  'No se pudo completar la operación. Revisa los datos e inténtalo de nuevo.':
    'The operation could not be completed. Check the values and try again.',
  'Si la cuenta existe, recibirás un enlace de recuperación.':
    'If the account exists, you will receive a recovery link.',
  'Contraseña actualizada. Ya puedes iniciar sesión.':
    'Password updated. You can sign in now.',
  'Miembros e invitaciones de la organización activa.':
    'Members and invitations of the active organization.',
  'Invitar miembro': 'Invite member',
  'Invitaciones pendientes': 'Pending invitations',
  'No hay invitaciones pendientes.': 'No pending invitations.',
  'Sin miembros': 'No members',
  'Invita a la primera persona de esta organización.':
    'Invite the first person in this organization.',
  'Miembros': 'Members',
  'Nombre': 'Name',
  'Correo': 'Email',
  'Estado': 'Status',
  'Idioma': 'Language',
  'Alta': 'Created',
  'Rol': 'Role',
  'Acciones': 'Actions',
  'Activo': 'Active',
  'Invitado': 'Invited',
  'Suspendido': 'Suspended',
  'Eliminado': 'Removed',
  'Revocar': 'Revoke',
  'Cancelar': 'Cancel',
  'Cerrar': 'Close',
  'Guardar': 'Save',
  'Crear': 'Create',
  'Editar': 'Edit',
  'Buscar': 'Search',
  'Nuevo usuario': 'New user',
  'Ciclo de vida y pertenencia a organizaciones.': 'Lifecycle and organization membership.',
  'Propiedades de': 'Properties of',
  'Identidad': 'Identity',
  'Correo normalizado': 'Normalized email',
  'Correo verificado': 'Email verified',
  'Tema': 'Theme',
  'Configurada': 'Configured',
  'Sin contraseña': 'No password',
  'Última actualización': 'Last update',
  'Desactivado': 'Deactivated',
  'Administrador de plataforma': 'Platform administrator',
  'Usuario': 'User',
  'Habilitar': 'Enable',
  'Deshabilitar': 'Disable',
  'Mover': 'Move',
  'Eliminar': 'Delete',
  'Moviendo': 'Moving',
  'Organización destino': 'Target organization',
  'Selecciona…': 'Select…',
  'No se pudieron cargar los usuarios': 'Could not load users',
  'No se pudieron cargar las organizaciones': 'Could not load organizations',
  'No se pudieron cargar los miembros': 'Could not load members',
  'Estado actualizado': 'Status updated',
  'No se pudo cambiar el estado': 'Could not change the status',
  'Usuario eliminado': 'User deleted',
  'No se pudo eliminar': 'Could not delete',
  'Usuario movido': 'User moved',
  'No se pudo mover': 'Could not move',
  'Usuario actualizado': 'User updated',
  'No se pudo actualizar': 'Could not update',
  'Usuario creado': 'User created',
  'No se pudo crear': 'Could not create',
  'Revisa los valores': 'Check the values',
  'Revisa los datos': 'Check the details',
  'Marca e identidad del producto.': 'Product brand and identity.',
  'Nombre del producto': 'Product name',
  'URL del logo': 'Logo URL',
  'https://… o una ruta del propio sitio. Déjalo vacío para usar la marca integrada.':
    'https://… or a path on this site. Leave empty to use the built-in mark.',
  'Guardando': 'Saving',
  'Configuración guardada': 'Settings saved',
  'No se pudo guardar': 'Could not save',
  'Se muestra en el login y en la cabecera.': 'Shown on the login screen and header.',
  'Mínimo 12 caracteres; no puede contener el correo ni el nombre.':
    'At least 12 characters; it cannot contain the email or name.',
  'Recibirá un enlace para unirse a la organización.':
    'They will receive a link to join the organization.',
  'Invitación enviada': 'Invitation sent',
  'No se pudo invitar': 'Could not invite',
  'Inténtalo de nuevo': 'Try again',
  'Invitación revocada': 'Invitation revoked',
  'No se pudo revocar': 'Could not revoke',
  '(tú)': '(you)',
};

type Context = { locale: string; t: (source: string) => string };

const I18nContext = createContext<Context>({ locale: 'es', t: (source) => source });

export function I18nProvider({
  locale,
  children,
}: {
  locale: string;
  children: ReactNode;
}) {
  const t = (source: string) => (locale.startsWith('en') ? (en[source] ?? source) : source);
  return <I18nContext.Provider value={{ locale, t }}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  return useContext(I18nContext);
}

export const LOCALES = [
  { value: 'es', label: 'Español' },
  { value: 'en', label: 'English' },
];
