import type {
  AdminUser,
  ApiClient,
  AuthSession,
  LoginResult,
  MfaEnrollment,
  MfaStatus,
  Branding,
  EmailSettings,
  Invitation,
  Member,
  Organization,
  OrganizationOption,
} from './types.js';

async function request(path: string, init?: RequestInit): Promise<Response> {
  const response = await fetch(path, {
    ...init,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });
  return response;
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return (await response.json()) as T;
}

/** Real API adapter. Session lives in an HttpOnly cookie. */
export const httpClient: ApiClient = {
  async getBranding() {
    const body = await json<{ product_name: string; logo_url: string | null }>('/v1/branding');
    return { productName: body.product_name, logoUrl: body.logo_url };
  },
  async updateBranding(branding) {
    const body = await json<{ product_name: string; logo_url: string | null }>(
      '/v1/admin/settings',
      {
        method: 'PUT',
        body: JSON.stringify({
          product_name: branding.productName,
          logo_url: branding.logoUrl,
        }),
      },
    );
    return { productName: body.product_name, logoUrl: body.logo_url };
  },
  async listAdminUsers(search) {
    const body = await json<{ users: Array<Record<string, unknown>> }>(
      `/v1/admin/users?search=${encodeURIComponent(search)}`,
    );
    return body.users.map((user) => ({
      id: String(user.id),
      displayName: String(user.display_name),
      email: String(user.email),
      emailVerified: Boolean(user.email_verified),
      emailNormalized: String(user.email_normalized),
      status: user.status as AdminUser['status'],
      locale: String(user.locale),
      theme: String(user.theme),
      hasPassword: Boolean(user.has_password),
      mfaEnabled: Boolean(user.mfa_enabled),
      isAdmin: Boolean(user.is_admin),
      createdAt: String(user.created_at),
      updatedAt: String(user.updated_at),
      deactivatedAt: (user.deactivated_at as string | null) ?? null,
      memberships: (user.memberships as Array<Record<string, string>>).map((membership) => ({
        organizationId: membership.organization_id ?? '',
        organizationName: membership.organization_name ?? '',
        status: membership.status ?? '',
        joinedAt: membership.joined_at ?? null,
        createdAt: membership.created_at ?? '',
      })),
    }));
  },
  async listAdminOrganizations() {
    const body = await json<Array<{ id: string; name: string }>>('/v1/admin/organizations');
    return body satisfies OrganizationOption[];
  },
  async setUserStatus(userId, status) {
    const response = await request(`/v1/admin/users/${userId}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    if (!response.ok) throw new Error('No se pudo cambiar el estado');
  },
  async getEmailSettings() {
    const body = await json<{
      mode: EmailSettings['mode'];
      host: string;
      port: number;
      username: string;
      from: string;
      tls: boolean;
      password_configured: boolean;
    }>('/v1/admin/email');
    return {
      mode: body.mode,
      host: body.host,
      port: body.port,
      username: body.username,
      from: body.from,
      tls: body.tls,
      passwordConfigured: body.password_configured,
    } satisfies EmailSettings;
  },
  async updateEmailSettings(settings, password) {
    const response = await request('/v1/admin/email', {
      method: 'PUT',
      body: JSON.stringify({
        mode: settings.mode,
        host: settings.host,
        port: settings.port,
        username: settings.username,
        password,
        from: settings.from,
        tls: settings.tls,
      }),
    });
    if (!response.ok) throw new Error('No se pudo guardar el correo');
  },
  async testEmail() {
    const response = await request('/v1/admin/email/test', { method: 'POST' });
    if (!response.ok) throw new Error('No se pudo enviar la prueba');
  },
  async setUserAdmin(userId, isAdmin) {
    const response = await request(`/v1/admin/users/${userId}/admin`, {
      method: 'PUT',
      body: JSON.stringify({ is_admin: isAdmin }),
    });
    if (!response.ok) throw new Error('No se pudo cambiar el rol');
  },
  async createAdminUser(input) {
    const response = await request('/v1/admin/users', {
      method: 'POST',
      body: JSON.stringify({
        email: input.email,
        display_name: input.displayName,
        locale: input.locale,
        password: input.password,
        is_admin: input.isAdmin,
      }),
    });
    if (!response.ok) throw new Error('No se pudo crear el usuario');
  },
  async updateUserProfile(userId, displayName, locale) {
    const response = await request(`/v1/admin/users/${userId}`, {
      method: 'PUT',
      body: JSON.stringify({ display_name: displayName, locale }),
    });
    if (!response.ok) throw new Error('No se pudo actualizar');
  },
  async removeUser(userId) {
    const response = await request(`/v1/admin/users/${userId}`, { method: 'DELETE' });
    if (!response.ok) throw new Error('No se pudo eliminar');
  },
  async moveUser(userId, fromOrganizationId, toOrganizationId) {
    const response = await request(`/v1/admin/users/${userId}/move`, {
      method: 'POST',
      body: JSON.stringify({
        from_organization_id: fromOrganizationId,
        to_organization_id: toOrganizationId,
      }),
    });
    if (!response.ok) throw new Error('No se pudo mover');
  },
  async setTheme(theme) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ theme }),
    });
    if (!response.ok) throw new Error('No se pudo guardar el tema');
  },
  async invitationInfo(token) {
    const body = await json<{ organization_name: string; email: string }>(
      `/v1/invitations/${encodeURIComponent(token)}`,
    );
    return { organizationName: body.organization_name, email: body.email };
  },
  async acceptInvitation(token) {
    const response = await request(`/v1/invitations/${encodeURIComponent(token)}/accept`, {
      method: 'POST',
    });
    if (!response.ok) throw new Error('No se pudo aceptar la invitación');
  },
  async changePassword(currentPassword, newPassword) {
    const response = await request('/v1/auth/password', {
      method: 'PUT',
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
    if (!response.ok) throw new Error('No se pudo cambiar la contraseña');
  },
  async setLocale(locale) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ locale }),
    });
    if (!response.ok) throw new Error('No se pudo guardar el idioma');
  },
  async setTimezone(timezone) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ timezone }),
    });
    if (!response.ok) throw new Error('No se pudo guardar la zona horaria');
  },
  async setSecurityNotifications(enabled) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ notify_security_email: enabled }),
    });
    if (!response.ok) throw new Error('No se pudieron guardar los avisos');
  },
  async currentSession() {
    const response = await request('/v1/auth/session');
    if (response.status === 401) return null;
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = (await response.json()) as {
      identity_id: string;
      organization_id: string | null;
      is_admin: boolean;
      theme: AuthSession['theme'];
      locale: string;
      timezone: string;
      notify_security_email: boolean;
      mfa_enabled: boolean;
      amr: string[];
      aal: number;
      step_up_fresh: boolean;
    };
    return {
      identityId: body.identity_id,
      organizationId: body.organization_id,
      isAdmin: body.is_admin,
      theme: body.theme,
      locale: body.locale,
      timezone: body.timezone,
      notifySecurityEmail: body.notify_security_email,
      mfaEnabled: body.mfa_enabled,
      amr: body.amr,
      aal: body.aal,
      stepUpFresh: body.step_up_fresh,
    } satisfies AuthSession;
  },
  async login(email, password) {
    const response = await request('/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    if (response.status === 204) return { mfaRequired: false } satisfies LoginResult;
    if (response.ok) {
      const body = (await response.json()) as { mfa_required: boolean; challenge?: string };
      if (body.mfa_required && !body.challenge) {
        throw new Error('Respuesta de autenticación incompleta');
      }
      return {
        mfaRequired: body.mfa_required,
        challenge: body.challenge,
      } satisfies LoginResult;
    }
    throw new Error('Credenciales incorrectas');
  },
  async verifyMfa(challenge, code) {
    const response = await request('/v1/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ challenge, code }),
    });
    if (!response.ok) throw new Error('Código de verificación incorrecto');
  },
  async mfaStatus() {
    const body = await json<{
      enabled: boolean;
      factor_id: string | null;
      confirmed_at: string | null;
      recovery_remaining: number;
    }>('/v1/auth/mfa');
    return {
      enabled: body.enabled,
      factorId: body.factor_id,
      confirmedAt: body.confirmed_at,
      recoveryRemaining: body.recovery_remaining,
    } satisfies MfaStatus;
  },
  async enrollMfa() {
    const body = await json<{
      factor_id: string;
      secret: string;
      otpauth_uri: string;
      qr_data_uri: string;
    }>('/v1/auth/mfa/enroll', { method: 'POST' });
    return {
      factorId: body.factor_id,
      secret: body.secret,
      otpauthUri: body.otpauth_uri,
      qrDataUri: body.qr_data_uri,
    } satisfies MfaEnrollment;
  },
  async confirmMfaEnrollment(factorId, code) {
    const body = await json<{ recovery_codes: string[] }>(
      '/v1/auth/mfa/enroll/confirm',
      {
        method: 'POST',
        body: JSON.stringify({ factor_id: factorId, code }),
      },
    );
    return body.recovery_codes;
  },
  async disableMfa(password) {
    const response = await request('/v1/auth/mfa', {
      method: 'DELETE',
      body: JSON.stringify({ password }),
    });
    if (!response.ok) throw new Error('No se pudo desactivar la verificación');
  },
  async stepUp(code) {
    const response = await request('/v1/auth/step-up', {
      method: 'POST',
      body: JSON.stringify({ code }),
    });
    if (!response.ok) throw new Error('No se pudo verificar el código');
  },
  async logout() {
    await request('/v1/auth/logout', { method: 'POST' });
  },
  async verifyEmail(token) {
    const response = await request('/v1/auth/email/verify', {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
    if (!response.ok) throw new Error('No se pudo verificar el correo');
  },
  async requestEmailVerification(email) {
    await request('/v1/auth/email/verification', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
  },
  async requestPasswordReset(email) {
    await request('/v1/auth/password-reset/request', {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
  },
  async confirmPasswordReset(token, password) {
    const response = await request('/v1/auth/password-reset/confirm', {
      method: 'POST',
      body: JSON.stringify({ token, password }),
    });
    if (!response.ok) throw new Error('No se pudo cambiar la contraseña');
  },
  async listOrganizations() {
    const body = await json<Array<{ id: string; slug: string; name: string }>>(
      '/v1/auth/organizations',
    );
    return body.map((organization) => ({
      id: organization.id,
      slug: organization.slug,
      name: organization.name,
    }));
  },
  async switchOrganization(organizationId) {
    const response = await request('/v1/auth/organization', {
      method: 'POST',
      body: JSON.stringify({ organization_id: organizationId }),
    });
    if (!response.ok) throw new Error('No se pudo cambiar de organización');
  },
  async listMembers(organizationId) {
    return json<Member[]>(`/v1/organizations/${organizationId}/members`);
  },
  async listInvitations(organizationId) {
    return json<Invitation[]>(`/v1/organizations/${organizationId}/invitations`);
  },
  async invite(organizationId, email) {
    const response = await request(`/v1/organizations/${organizationId}/invitations`, {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
    if (!response.ok) throw new Error('No se pudo invitar');
  },
  async revoke(organizationId, invitationId) {
    const response = await request(
      `/v1/organizations/${organizationId}/invitations/${invitationId}`,
      { method: 'DELETE' },
    );
    if (!response.ok) throw new Error('No se pudo revocar');
  },
};
