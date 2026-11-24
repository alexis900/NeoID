import type { ApiClient, AuthSession, Invitation, Member, Organization } from './types.js';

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
  async currentSession() {
    const response = await request('/v1/auth/session');
    if (response.status === 401) return null;
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const body = (await response.json()) as { identity_id: string; organization_id: string | null };
    return { identityId: body.identity_id, organizationId: body.organization_id } satisfies AuthSession;
  },
  async login(email, password) {
    const response = await request('/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
    if (!response.ok) throw new Error('Credenciales incorrectas');
  },
  async logout() {
    await request('/v1/auth/logout', { method: 'POST' });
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
