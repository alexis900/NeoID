import type { ApiClient, Invitation, Member, Organization } from './types.js';

const organizations: Organization[] = [
  { id: 'org-acme', name: 'Acme Labs', slug: 'acme-labs' },
  { id: 'org-neo', name: 'Neo Community', slug: 'neo-community' },
];

const members: Record<string, Member[]> = {
  'org-acme': [
    { id: 'm-1', name: 'Ada Lovelace', email: 'ada@acme.test', status: 'active' },
    { id: 'm-2', name: 'Grace Hopper', email: 'grace@acme.test', status: 'active' },
    { id: 'm-3', name: 'Alan Turing', email: 'alan@acme.test', status: 'invited' },
  ],
  'org-neo': [
    { id: 'm-4', name: 'Ada Lovelace', email: 'ada@acme.test', status: 'active' },
    { id: 'm-5', name: 'Katherine Johnson', email: 'katherine@neo.test', status: 'suspended' },
  ],
};

const invitations: Record<string, Invitation[]> = { 'org-acme': [], 'org-neo': [] };

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Deterministic in-memory adapter used until the API is wired. */
export const mockClient: ApiClient = {
  async getBranding() {
    return { productName: 'NeoID', logoUrl: null };
  },
  async updateBranding(branding) {
    return branding;
  },
  async listAdminUsers() {
    return [];
  },
  async listAdminOrganizations() {
    return organizations.map((organization) => ({ id: organization.id, name: organization.name }));
  },
  async setUserStatus() {
    return;
  },
  async updateUserProfile() {
    return;
  },
  async setUserAdmin() {
    return;
  },
  async createAdminUser() {
    return;
  },
  async getEmailSettings() {
    return {
      mode: 'discard' as const,
      host: '',
      port: 587,
      username: '',
      from: '',
      tls: true,
      passwordConfigured: false,
    };
  },
  async updateEmailSettings() {
    return;
  },
  async testEmail() {
    return;
  },
  async removeUser() {
    return;
  },
  async moveUser() {
    return;
  },
  async setTheme() {
    return;
  },
  async setLocale() {
    return;
  },
  async setTimezone() {
    return;
  },
  async setSecurityNotifications() {
    return;
  },
  async changePassword() {
    return;
  },
  async invitationInfo() {
    return { organizationName: 'Demo Org', email: 'demo@example.test' };
  },
  async acceptInvitation() {
    return;
  },
  async currentSession() {
    return {
      identityId: 'demo-identity',
      organizationId: 'org-acme',
      isAdmin: true,
      theme: 'light' as const,
      locale: 'es',
      timezone: 'Europe/Madrid',
      notifySecurityEmail: true,
      mfaEnabled: false,
      amr: ['pwd'],
      aal: 1,
      stepUpFresh: false,
    };
  },
  async login() {
    return { mfaRequired: false };
  },
  async verifyMfa() {
    return;
  },
  async mfaStatus() {
    return {
      enabled: false,
      factorId: null,
      confirmedAt: null,
      recoveryRemaining: 0,
    };
  },
  async enrollMfa() {
    return {
      factorId: 'factor-demo',
      secret: 'JBSWY3DPEHPK3PXP',
      otpauthUri: 'otpauth://totp/NeoID:demo?secret=JBSWY3DPEHPK3PXP',
      qrDataUri: '',
    };
  },
  async confirmMfaEnrollment() {
    return Array.from({ length: 10 }, (_, index) => `DEMOCODE-${index}`);
  },
  async disableMfa() {
    return;
  },
  async stepUp() {
    return;
  },
  async logout() {
    return;
  },
  async verifyEmail() {
    return;
  },
  async requestEmailVerification() {
    return;
  },
  async requestPasswordReset() {
    return;
  },
  async confirmPasswordReset() {
    return;
  },
  async listOrganizations() {
    return organizations;
  },
  async switchOrganization() {
    return;
  },
  async listMembers(organizationId) {
    return members[organizationId] ?? [];
  },
  async listInvitations(organizationId) {
    return invitations[organizationId] ?? [];
  },
  async invite(organizationId, email) {
    if (!EMAIL.test(email)) throw new Error('El correo no es válido');
    const list = invitations[organizationId] ?? [];
    list.push({ id: `inv-${list.length + 1}`, email });
    invitations[organizationId] = list;
    members[organizationId] = [
      ...(members[organizationId] ?? []),
      { id: `m-${Date.now()}`, name: email, email, status: 'invited' },
    ];
  },
  async revoke(organizationId, invitationId) {
    invitations[organizationId] = (invitations[organizationId] ?? []).filter(
      (invitation) => invitation.id !== invitationId,
    );
  },
};
