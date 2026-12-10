import type {
  AdminUser,
  ApiClient,
  AuthSession,
  LoginResult,
  MfaEnrollment,
  MfaStatus,
  Passkey,
  PasskeyLoginStart,
  PasskeyRegistrationStart,
  Branding,
  EmailSettings,
  Invitation,
  Group,
  GroupMember,
  Member,
  Organization,
  Permission,
  Role,
  OrganizationOption,
  ConsentInfo,
  Application,
  OAuthClient,
} from './types.js';

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') return null;
  for (const part of document.cookie.split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return decodeURIComponent(rest.join('='));
  }
  return null;
}

function csrfToken(): string | null {
  return readCookie('__Host-neoid_csrf') ?? readCookie('neoid_csrf');
}

async function request(path: string, init?: RequestInit): Promise<Response> {
  const method = (init?.method ?? 'GET').toUpperCase();
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  const csrf = mutating ? csrfToken() : null;
  const response = await fetch(path, {
    ...init,
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
      ...(init?.headers ?? {}),
    },
  });
  return response;
}

/** Typed API failure carrying the problem+json type and status. */
export class ApiError extends Error {
  readonly status: number;
  readonly type: string | null;
  readonly retryAfter: number | null;

  constructor(status: number, message: string, type: string | null, retryAfter: number | null = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.type = type;
    this.retryAfter = retryAfter;
  }
}

/** The server requires a fresh second factor before repeating the operation. */
export class StepUpRequiredError extends Error {
  constructor() {
    super('step-up required');
    this.name = 'StepUpRequiredError';
  }
}

async function problemType(response: Response): Promise<string | null> {
  try {
    const body = (await response.clone().json()) as { type?: unknown };
    return typeof body.type === 'string' ? body.type : null;
  } catch {
    return null;
  }
}

async function json<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await request(path, init);
  if (!response.ok) {
    const type = await problemType(response);
    if (type === 'urn:neoid:step-up-required') throw new StepUpRequiredError();
    if (response.status === 401 && typeof window !== 'undefined') {
      window.dispatchEvent(new Event('neoid:unauthorized'));
    }
    const retry = response.headers.get('retry-after');
    const retryAfter = retry ? Number.parseInt(retry, 10) : null;
    const message =
      response.status === 429
        ? 'app.too-many-attempts-wait-a-few-minutes'
        : response.status >= 500
          ? 'app.server-error-try-again-later'
          : `HTTP ${response.status}`;
    throw new ApiError(response.status, message, type, Number.isFinite(retryAfter) ? retryAfter : null);
  }
  return (await response.json()) as T;
}

/** Real API adapter. Session lives in an HttpOnly cookie. */
export const httpClient: ApiClient = {
  async getChangelog() {
    return json<{ version: string; markdown: string }>('/v1/system/changelog');
  },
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
      hasAvatar: Boolean(user.has_avatar),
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
    if (!response.ok) throw new Error('admin.could-not-change-the-status');
  },
  async getEmailSettings() {
    const body = await json<{
      mode: EmailSettings['mode'];
      host: string;
      port: number;
      username: string;
      from: string;
      from_name: string;
      tls: boolean;
      password_configured: boolean;
    }>('/v1/admin/email');
    return {
      mode: body.mode,
      host: body.host,
      port: body.port,
      username: body.username,
      from: body.from,
      fromName: body.from_name,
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
        from_name: settings.fromName,
        tls: settings.tls,
      }),
    });
    if (!response.ok) throw new Error('admin.could-not-save-email-settings');
  },
  async testEmail() {
    const response = await request('/v1/admin/email/test', { method: 'POST' });
    if (!response.ok) throw new Error('admin.could-not-send-the-test');
  },
  async setUserAdmin(userId, isAdmin) {
    const response = await request(`/v1/admin/users/${userId}/admin`, {
      method: 'PUT',
      body: JSON.stringify({ is_admin: isAdmin }),
    });
    if (!response.ok) throw new Error('app.could-not-change-the-role');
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
    if (!response.ok) throw new Error('app.could-not-create-the-user');
  },
  async updateUserProfile(userId, displayName, locale) {
    const response = await request(`/v1/admin/users/${userId}`, {
      method: 'PUT',
      body: JSON.stringify({ display_name: displayName, locale }),
    });
    if (!response.ok) throw new Error('admin.could-not-update');
  },
  async removeUser(userId) {
    const response = await request(`/v1/admin/users/${userId}`, { method: 'DELETE' });
    if (!response.ok) throw new Error('admin.could-not-delete');
  },
  async resetUserMfa(userId) {
    const response = await request(`/v1/admin/users/${userId}/mfa`, {
      method: 'DELETE',
    });
    if (!response.ok) throw new Error('admin.could-not-reset-the-second-factor');
  },
  async moveUser(userId, fromOrganizationId, toOrganizationId) {
    const response = await request(`/v1/admin/users/${userId}/move`, {
      method: 'POST',
      body: JSON.stringify({
        from_organization_id: fromOrganizationId,
        to_organization_id: toOrganizationId,
      }),
    });
    if (!response.ok) throw new Error('admin.could-not-move');
  },
  async setTheme(theme) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ theme }),
    });
    if (!response.ok) throw new Error('app.could-not-save-the-theme');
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
    if (!response.ok) throw new Error('app.could-not-accept-the-invitation');
  },
  async changePassword(currentPassword, newPassword) {
    const response = await request('/v1/auth/password', {
      method: 'PUT',
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword,
      }),
    });
    if (!response.ok) throw new Error('account.could-not-change-the-password');
  },
  async setLocale(locale) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ locale }),
    });
    if (!response.ok) throw new Error('app.could-not-save-the-language');
  },
  async setTimezone(timezone) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ timezone }),
    });
    if (!response.ok) throw new Error('app.could-not-save-the-time-zone');
  },
  async setSecurityNotifications(enabled) {
    const response = await request('/v1/auth/preferences', {
      method: 'PUT',
      body: JSON.stringify({ notify_security_email: enabled }),
    });
    if (!response.ok) throw new Error('app.could-not-save-the-notifications');
  },
  async uploadAvatar(file) {
    const response = await request('/v1/auth/avatar', {
      method: 'PUT',
      headers: { 'Content-Type': file.type },
      body: file,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = (await response.json()) as { url: string };
    return { url: body.url };
  },
  async deleteAvatar() {
    const response = await request('/v1/auth/avatar', { method: 'DELETE' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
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
      avatar_url: string | null;
      notify_security_email: boolean;
      mfa_enabled: boolean;
      passkey_enabled: boolean;
      amr: string[];
      aal: number;
      step_up_fresh: boolean;
      mfa_enrollment_required: boolean;
      mfa_verification_required?: boolean;
    };
    return {
      identityId: body.identity_id,
      organizationId: body.organization_id,
      isAdmin: body.is_admin,
      theme: body.theme,
      locale: body.locale,
      timezone: body.timezone,
      avatarUrl: body.avatar_url,
      notifySecurityEmail: body.notify_security_email,
      mfaEnabled: body.mfa_enabled,
      passkeyEnabled: body.passkey_enabled,
      amr: body.amr,
      aal: body.aal,
      stepUpFresh: body.step_up_fresh,
      mfaEnrollmentRequired: body.mfa_enrollment_required,
      mfaVerificationRequired: body.mfa_verification_required ?? false,
    } satisfies AuthSession;
  },
  async login(email, password) {
    const response = await request('/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    if (response.status === 204) return { mfaRequired: false } satisfies LoginResult;
    if (response.ok) {
      const body = (await response.json()) as {
        mfa_required: boolean;
        mfa_enrollment_required?: boolean;
        challenge?: string;
      };
      if (body.mfa_required && !body.challenge) {
        throw new Error('app.incomplete-authentication-response');
      }
      return {
        mfaRequired: body.mfa_required,
        mfaEnrollmentRequired: body.mfa_enrollment_required ?? false,
        challenge: body.challenge,
      } satisfies LoginResult;
    }
    if (response.status === 429) {
      throw new Error('app.too-many-attempts-wait-a-few-minutes');
    }
    if (response.status >= 500) {
      throw new Error('app.server-error-try-again-later');
    }
    throw new Error('app.invalid-credentials');
  },
  async verifyMfa(challenge, code) {
    const response = await request('/v1/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ challenge, code }),
    });
    if (!response.ok) throw new Error('app.invalid-verification-code');
  },
  async startPasskeyLogin(challenge) {
    const body = await json<{
      challenge_id: string;
      public_key: PasskeyLoginStart['publicKey'];
    }>('/v1/auth/webauthn/authenticate/start', {
      method: 'POST',
      body: JSON.stringify({ challenge }),
    });
    return {
      challengeId: body.challenge_id,
      publicKey: body.public_key,
    } satisfies PasskeyLoginStart;
  },
  async finishPasskeyLogin(challengeId, credential) {
    const response = await request('/v1/auth/webauthn/authenticate/finish', {
      method: 'POST',
      body: JSON.stringify({ challenge_id: challengeId, credential }),
    });
    if (!response.ok) throw new Error('No se pudo verificar con passkey');
  },
  async startPasskeyRegistration(password) {
    const body = await json<{
      challenge_id: string;
      public_key: PasskeyRegistrationStart['publicKey'];
    }>('/v1/auth/webauthn/register/start', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
    return {
      challengeId: body.challenge_id,
      publicKey: body.public_key,
    } satisfies PasskeyRegistrationStart;
  },
  async finishPasskeyRegistration(challengeId, name, credential) {
    return mapPasskey(
      await json<Record<string, unknown>>('/v1/auth/webauthn/register/finish', {
        method: 'POST',
        body: JSON.stringify({ challenge_id: challengeId, name, credential }),
      }),
    );
  },
  async startPasskeyStepUp() {
    const body = await json<{
      challenge_id: string;
      public_key: PasskeyLoginStart['publicKey'];
    }>('/v1/auth/webauthn/step-up/start', {
      method: 'POST',
      body: JSON.stringify({}),
    });
    return {
      challengeId: body.challenge_id,
      publicKey: body.public_key,
    } satisfies PasskeyLoginStart;
  },
  async finishPasskeyStepUp(challengeId, credential) {
    const response = await request('/v1/auth/webauthn/step-up/finish', {
      method: 'POST',
      body: JSON.stringify({ challenge_id: challengeId, credential }),
    });
    if (!response.ok) {
      if ((await problemType(response)) === 'urn:neoid:step-up-required') {
        throw new StepUpRequiredError();
      }
      throw new Error('No se pudo elevar la sesión con passkey');
    }
  },
  async listPasskeys() {
    const body = await json<Array<Record<string, unknown>>>('/v1/auth/webauthn/passkeys');
    return body.map(mapPasskey);
  },
  async renamePasskey(id, name, password) {
    return mapPasskey(
      await json<Record<string, unknown>>(
        `/v1/auth/webauthn/passkeys/${encodeURIComponent(id)}`,
        {
          method: 'PUT',
          body: JSON.stringify({ name, password }),
        },
      ),
    );
  },
  async deletePasskey(id, password) {
    const response = await request(
      `/v1/auth/webauthn/passkeys/${encodeURIComponent(id)}`,
      {
        method: 'DELETE',
        body: JSON.stringify({ password }),
      },
    );
    if (!response.ok) {
      if ((await problemType(response)) === 'urn:neoid:step-up-required') {
        throw new StepUpRequiredError();
      }
      throw new Error('No se pudo eliminar la passkey');
    }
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
  async enrollMfa(password) {
    const body = await json<{
      factor_id: string;
      secret: string;
      otpauth_uri: string;
      qr_data_uri: string;
    }>('/v1/auth/mfa/enroll', {
      method: 'POST',
      body: JSON.stringify({ password }),
    });
    return {
      factorId: body.factor_id,
      secret: body.secret,
      otpauthUri: body.otpauth_uri,
      qrDataUri: body.qr_data_uri,
    } satisfies MfaEnrollment;
  },
  async confirmMfaEnrollment(factorId, code, password) {
    const body = await json<{ recovery_codes: string[] }>(
      '/v1/auth/mfa/enroll/confirm',
      {
        method: 'POST',
        body: JSON.stringify({ factor_id: factorId, code, password }),
      },
    );
    return body.recovery_codes;
  },
  async disableMfa(password) {
    const response = await request('/v1/auth/mfa', {
      method: 'DELETE',
      body: JSON.stringify({ password }),
    });
    if (!response.ok) throw new Error('app.could-not-disable-verification');
  },
  async stepUp(code) {
    const response = await request('/v1/auth/step-up', {
      method: 'POST',
      body: JSON.stringify({ code }),
    });
    if (!response.ok) throw new Error('app.could-not-verify-the-code');
  },
  async regenerateRecoveryCodes() {
    const response = await request('/v1/auth/mfa/recovery-codes', { method: 'POST' });
    if (!response.ok) {
      if ((await problemType(response)) === 'urn:neoid:step-up-required') {
        throw new StepUpRequiredError();
      }
      throw new Error('No se pudieron regenerar los códigos');
    }
    const body = (await response.json()) as { recovery_codes: string[] };
    return body.recovery_codes;
  },
  async logout() {
    await request('/v1/auth/logout', { method: 'POST' });
  },
  async verifyEmail(token) {
    const response = await request('/v1/auth/email/verify', {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
    if (!response.ok) throw new Error('app.could-not-verify-the-email');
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
    if (!response.ok) throw new Error('account.could-not-change-the-password');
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
    if (!response.ok) {
      if ((await problemType(response)) === 'urn:neoid:step-up-required') {
        throw new StepUpRequiredError();
      }
      throw new Error('app.could-not-switch-organization');
    }
  },
  async listMembers(organizationId) {
    const body = await json<Array<Record<string, unknown>>>(
      `/v1/organizations/${organizationId}/members`,
    );
    return body.map((member) => ({
      membershipId: String(member.membership_id),
      identityId: String(member.identity_id),
      displayName: String(member.display_name),
      email: String(member.email),
      status: member.status as Member['status'],
    })) satisfies Member[];
  },
  async listRoles(organizationId) {
    return mapRoles(
      await json<Array<Record<string, unknown>>>(`/v1/organizations/${organizationId}/roles`),
    );
  },
  async createRole(organizationId, input) {
    const body = await json<Record<string, unknown>>(
      `/v1/organizations/${organizationId}/roles`,
      { method: 'POST', body: JSON.stringify(input) },
    );
    return mapRole(body);
  },
  async updateRole(organizationId, roleId, input) {
    const body = await json<Record<string, unknown>>(
      `/v1/organizations/${organizationId}/roles/${roleId}`,
      { method: 'PUT', body: JSON.stringify(input) },
    );
    return mapRole(body);
  },
  async deleteRole(organizationId, roleId) {
    const response = await request(`/v1/organizations/${organizationId}/roles/${roleId}`, {
      method: 'DELETE',
    });
    if (!response.ok) throw new Error('app.could-not-delete-the-role');
  },
  async membershipRoles(organizationId, membershipId) {
    return mapRoles(
      await json<Array<Record<string, unknown>>>(
        `/v1/organizations/${organizationId}/members/${membershipId}/roles`,
      ),
    );
  },
  async assignRole(organizationId, membershipId, roleId) {
    const response = await request(
      `/v1/organizations/${organizationId}/members/${membershipId}/roles/${roleId}`,
      { method: 'PUT' },
    );
    if (!response.ok) throw new Error('app.could-not-assign-the-role');
  },
  async unassignRole(organizationId, membershipId, roleId) {
    const response = await request(
      `/v1/organizations/${organizationId}/members/${membershipId}/roles/${roleId}`,
      { method: 'DELETE' },
    );
    if (!response.ok) throw new Error('app.could-not-remove-the-role');
  },
  async listGroups(organizationId) {
    return mapGroups(
      await json<Array<Record<string, unknown>>>(`/v1/organizations/${organizationId}/groups`),
    );
  },
  async createGroup(organizationId, input) {
    return mapGroup(
      await json<Record<string, unknown>>(`/v1/organizations/${organizationId}/groups`, {
        method: 'POST',
        body: JSON.stringify(input),
      }),
    );
  },
  async updateGroup(organizationId, groupId, input) {
    return mapGroup(
      await json<Record<string, unknown>>(
        `/v1/organizations/${organizationId}/groups/${groupId}`,
        { method: 'PUT', body: JSON.stringify(input) },
      ),
    );
  },
  async deleteGroup(organizationId, groupId) {
    const response = await request(`/v1/organizations/${organizationId}/groups/${groupId}`, {
      method: 'DELETE',
    });
    if (!response.ok) throw new Error('app.could-not-delete-the-group');
  },
  async groupMembers(organizationId, groupId) {
    const body = await json<Array<Record<string, unknown>>>(
      `/v1/organizations/${organizationId}/groups/${groupId}/members`,
    );
    return body.map((member) => ({
      membershipId: String(member.membership_id),
      identityId: String(member.identity_id),
      displayName: String(member.display_name),
      email: String(member.email),
    })) satisfies GroupMember[];
  },
  async addGroupMember(organizationId, groupId, membershipId) {
    const response = await request(
      `/v1/organizations/${organizationId}/groups/${groupId}/members/${membershipId}`,
      { method: 'PUT' },
    );
    if (!response.ok) throw new Error('app.could-not-add-the-member');
  },
  async removeGroupMember(organizationId, groupId, membershipId) {
    const response = await request(
      `/v1/organizations/${organizationId}/groups/${groupId}/members/${membershipId}`,
      { method: 'DELETE' },
    );
    if (!response.ok) throw new Error('app.could-not-remove-the-member');
  },
  async groupRoles(organizationId, groupId) {
    return mapRoles(
      await json<Array<Record<string, unknown>>>(
        `/v1/organizations/${organizationId}/groups/${groupId}/roles`,
      ),
    );
  },
  async assignGroupRole(organizationId, groupId, roleId) {
    const response = await request(
      `/v1/organizations/${organizationId}/groups/${groupId}/roles/${roleId}`,
      { method: 'PUT' },
    );
    if (!response.ok) throw new Error('app.could-not-assign-the-role-to-the');
  },
  async unassignGroupRole(organizationId, groupId, roleId) {
    const response = await request(
      `/v1/organizations/${organizationId}/groups/${groupId}/roles/${roleId}`,
      { method: 'DELETE' },
    );
    if (!response.ok) throw new Error('app.could-not-remove-the-role-from-the');
  },
  async listPermissions() {
    const body = await json<Array<Record<string, unknown>>>('/v1/permissions');
    return body.map((permission) => ({
      key: String(permission.key),
      description: String(permission.description),
      category: String(permission.category),
    })) satisfies Permission[];
  },
  async myPermissions(organizationId) {
    return json<string[]>(`/v1/organizations/${organizationId}/me/permissions`);
  },
  async listInvitations(organizationId) {
    return json<Invitation[]>(`/v1/organizations/${organizationId}/invitations`);
  },
  async invite(organizationId, email) {
    const response = await request(`/v1/organizations/${organizationId}/invitations`, {
      method: 'POST',
      body: JSON.stringify({ email }),
    });
    if (!response.ok) throw new Error('app.could-not-invite');
  },
  async revoke(organizationId, invitationId) {
    const response = await request(
      `/v1/organizations/${organizationId}/invitations/${invitationId}`,
      { method: 'DELETE' },
    );
    if (!response.ok) throw new Error('app.could-not-revoke');
  },
  async consentInfo(requestId) {
    const body = await json<{
      client_name: string;
      organization_name: string;
      scopes: string[];
    }>(`/v1/oauth/consent/${encodeURIComponent(requestId)}`);
    return {
      clientName: body.client_name,
      organizationName: body.organization_name,
      scopes: body.scopes,
    } satisfies ConsentInfo;
  },
  async consentDecision(requestId, allow) {
    const body = await json<{ redirect: string }>(
      `/v1/oauth/consent/${encodeURIComponent(requestId)}`,
      { method: 'POST', body: JSON.stringify({ allow }) },
    );
    return body.redirect;
  },
  async listApplications(organizationId) {
    return mapApplications(
      await json<Array<Record<string, unknown>>>(
        `/v1/organizations/${organizationId}/applications`,
      ),
    );
  },
  async createApplication(organizationId, input) {
    return mapApplication(
      await json<Record<string, unknown>>(
        `/v1/organizations/${organizationId}/applications`,
        {
          method: 'POST',
          body: JSON.stringify({
            slug: input.slug,
            name: input.name,
            description: input.description,
            access_policy: input.accessPolicy,
            permissions: input.permissions,
            allowed_groups: input.allowedGroups,
            allowed_roles: input.allowedRoles,
          }),
        },
      ),
    );
  },
  async updateApplication(organizationId, applicationId, input) {
    return mapApplication(
      await json<Record<string, unknown>>(
        `/v1/organizations/${organizationId}/applications/${applicationId}`,
        {
          method: 'PUT',
          body: JSON.stringify({
            name: input.name,
            description: input.description,
            access_policy: input.accessPolicy,
            allowed_groups: input.allowedGroups,
            allowed_roles: input.allowedRoles,
          }),
        },
      ),
    );
  },
  async listClients(organizationId, applicationId) {
    return mapClients(
      await json<Array<Record<string, unknown>>>(
        `/v1/organizations/${organizationId}/applications/${applicationId}/clients`,
      ),
    );
  },
  async createClient(organizationId, applicationId, input) {
    return mapClient(
      await json<Record<string, unknown>>(
        `/v1/organizations/${organizationId}/applications/${applicationId}/clients`,
        {
          method: 'POST',
          body: JSON.stringify({
            client_id: input.clientId,
            client_type: input.clientType,
            redirect_uris: input.redirectUris,
            post_logout_uris: input.postLogoutUris,
            allowed_scopes: input.allowedScopes,
            require_pkce: input.requirePkce,
          }),
        },
      ),
    );
  },
};

function mapPasskey(body: Record<string, unknown>): Passkey {
  return {
    id: String(body.id),
    name: String(body.name),
    createdAt: String(body.created_at),
    lastUsedAt: body.last_used_at ? String(body.last_used_at) : null,
  };
}

function mapApplication(body: Record<string, unknown>): Application {
  return {
    id: String(body.id),
    slug: String(body.slug),
    name: String(body.name),
    description: String(body.description),
    status: String(body.status),
    accessPolicy: String(body.access_policy),
    permissions: (body.permissions as string[]) ?? [],
  };
}

function mapApplications(body: Array<Record<string, unknown>>): Application[] {
  return body.map(mapApplication);
}

function mapClient(body: Record<string, unknown>): OAuthClient {
  return {
    id: String(body.id),
    clientId: String(body.client_id),
    clientType: body.client_type as OAuthClient['clientType'],
    redirectUris: (body.redirect_uris as string[]) ?? [],
    postLogoutUris: (body.post_logout_uris as string[]) ?? [],
    allowedScopes: (body.allowed_scopes as string[]) ?? [],
    requirePkce: Boolean(body.require_pkce),
    secret: body.secret ? String(body.secret) : undefined,
  };
}

function mapClients(body: Array<Record<string, unknown>>): OAuthClient[] {
  return body.map(mapClient);
}

function mapRole(body: Record<string, unknown>): Role {
  return {
    id: String(body.id),
    key: String(body.key),
    name: String(body.name),
    description: String(body.description),
    isSystem: Boolean(body.is_system),
    permissions: (body.permissions as string[]) ?? [],
  };
}

function mapRoles(body: Array<Record<string, unknown>>): Role[] {
  return body.map(mapRole);
}

function mapGroup(body: Record<string, unknown>): Group {
  return {
    id: String(body.id),
    slug: String(body.slug),
    name: String(body.name),
    description: String(body.description),
    memberCount: Number(body.member_count),
  };
}

function mapGroups(body: Array<Record<string, unknown>>): Group[] {
  return body.map(mapGroup);
}
