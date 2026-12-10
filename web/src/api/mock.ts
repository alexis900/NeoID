import type { ApiClient, Invitation, Member, Organization } from './types.js';

const organizations: Organization[] = [
  { id: 'org-acme', name: 'Acme Labs', slug: 'acme-labs' },
  { id: 'org-neo', name: 'Neo Community', slug: 'neo-community' },
];

const members: Record<string, Member[]> = {
  'org-acme': [
    { membershipId: 'm-1', identityId: 'i-1', displayName: 'Ada Lovelace', email: 'ada@acme.test', status: 'active' },
    { membershipId: 'm-2', identityId: 'i-2', displayName: 'Grace Hopper', email: 'grace@acme.test', status: 'active' },
    { membershipId: 'm-3', identityId: 'i-3', displayName: 'Alan Turing', email: 'alan@acme.test', status: 'invited' },
  ],
  'org-neo': [
    { membershipId: 'm-4', identityId: 'i-1', displayName: 'Ada Lovelace', email: 'ada@acme.test', status: 'active' },
    { membershipId: 'm-5', identityId: 'i-4', displayName: 'Katherine Johnson', email: 'katherine@neo.test', status: 'suspended' },
  ],
};

const invitations: Record<string, Invitation[]> = { 'org-acme': [], 'org-neo': [] };

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** Deterministic in-memory adapter used until the API is wired. */
export const mockClient: ApiClient = {
  async getChangelog() {
    return { version: '0.5.0', markdown: '### Fixed\n- Example release note.' };
  },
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
      fromName: '',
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
  async resetUserMfa() {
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
  async uploadAvatar() {
    return { url: '/avatars/demo' };
  },
  async deleteAvatar() {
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
      avatarUrl: null,
      notifySecurityEmail: true,
      mfaEnabled: false,
      passkeyEnabled: false,
      amr: ['pwd'],
      aal: 1,
      stepUpFresh: false,
      mfaEnrollmentRequired: false,
      mfaVerificationRequired: false,
    };
  },
  async login() {
    return { mfaRequired: false, mfaEnrollmentRequired: false };
  },
  async verifyMfa() {
    return;
  },
  async startPasskeyLogin(challenge) {
    return {
      challengeId: 'passkey-login-demo',
      publicKey: {
        challenge,
        rpId: 'localhost',
        allowCredentials: [],
        userVerification: 'required',
      },
    };
  },
  async finishPasskeyLogin() {
    return;
  },
  async startPasskeyRegistration() {
    return {
      challengeId: 'passkey-register-demo',
      publicKey: {
        challenge: 'ZGVtby1jaGFsbGVuZ2U',
        rp: { name: 'NeoID' },
        user: {
          id: 'ZGVtby11c2Vy',
          name: 'demo@example.test',
          displayName: 'Demo',
        },
        pubKeyCredParams: [{ type: 'public-key' as const, alg: -7 }],
        authenticatorSelection: { userVerification: 'required' },
      },
    };
  },
  async finishPasskeyRegistration(_challengeId, name) {
    return {
      id: 'passkey-demo',
      name,
      createdAt: '2026-12-06 10:00',
      lastUsedAt: null,
    };
  },
  async startPasskeyStepUp() {
    return {
      challengeId: 'passkey-step-up-demo',
      publicKey: {
        challenge: 'ZGVtby1jaGFsbGVuZ2U',
        rpId: 'localhost',
        allowCredentials: [],
        userVerification: 'required',
      },
    };
  },
  async finishPasskeyStepUp() {
    return;
  },
  async listPasskeys() {
    return [];
  },
  async renamePasskey(id, name) {
    return { id, name, createdAt: '2026-12-06 10:00', lastUsedAt: null };
  },
  async deletePasskey() {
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
  async regenerateRecoveryCodes() {
    return Array.from({ length: 10 }, (_, index) => `DEMOCODE-${index}`);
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
  async listRoles() {
    return [
      { id: 'role-owner', key: 'owner', name: 'Owner', description: '', isSystem: true, permissions: ['org.settings.read'] },
      { id: 'role-member', key: 'member', name: 'Member', description: '', isSystem: true, permissions: ['org.settings.read'] },
    ];
  },
  async createRole(_organizationId, input) {
    return {
      id: `role-${Date.now()}`,
      key: input.key,
      name: input.name,
      description: input.description,
      isSystem: false,
      permissions: input.permissions,
    };
  },
  async updateRole(_organizationId, roleId, input) {
    return {
      id: roleId,
      key: 'custom',
      name: input.name,
      description: input.description,
      isSystem: false,
      permissions: input.permissions,
    };
  },
  async deleteRole() {
    return;
  },
  async membershipRoles() {
    return [];
  },
  async assignRole() {
    return;
  },
  async unassignRole() {
    return;
  },
  async listGroups() {
    return [];
  },
  async createGroup(_organizationId, input) {
    return { id: `group-${Date.now()}`, slug: input.slug, name: input.name, description: input.description, memberCount: 0 };
  },
  async updateGroup(_organizationId, groupId, input) {
    return { id: groupId, slug: 'demo', name: input.name, description: input.description, memberCount: 0 };
  },
  async deleteGroup() {
    return;
  },
  async groupMembers() {
    return [];
  },
  async addGroupMember() {
    return;
  },
  async removeGroupMember() {
    return;
  },
  async groupRoles() {
    return [];
  },
  async assignGroupRole() {
    return;
  },
  async unassignGroupRole() {
    return;
  },
  async listPermissions() {
    return [
      { key: 'org.group.manage', description: 'Gestionar grupos', category: 'org' },
      { key: 'org.role.manage', description: 'Gestionar roles', category: 'org' },
      { key: 'org.role.assign', description: 'Asignar roles', category: 'org' },
    ];
  },
  async myPermissions() {
    return ['org.settings.read', 'org.member.read', 'org.group.read', 'org.role.read'];
  },
  async invite(organizationId, email) {
    if (!EMAIL.test(email)) throw new Error('app.the-email-is-not-valid');
    const list = invitations[organizationId] ?? [];
    list.push({ id: `inv-${list.length + 1}`, email });
    invitations[organizationId] = list;
    members[organizationId] = [
      ...(members[organizationId] ?? []),
      {
        membershipId: `m-${Date.now()}`,
        identityId: `i-${Date.now()}`,
        displayName: email,
        email,
        status: 'invited',
      },
    ];
  },
  async revoke(organizationId, invitationId) {
    invitations[organizationId] = (invitations[organizationId] ?? []).filter(
      (invitation) => invitation.id !== invitationId,
    );
  },
  async consentInfo() {
    return {
      clientName: 'NeoDNS',
      organizationName: 'Acme Labs',
      scopes: ['openid', 'profile', 'email', 'neoid.permissions', 'neodns.zone.read'],
    };
  },
  async consentDecision() {
    return 'https://neodns.example.test/oauth2/callback?code=demo';
  },
  async listApplications() {
    return [
      {
        id: 'app-1',
        slug: 'neodns',
        name: 'NeoDNS',
        description: 'Zonas DNS del homelab',
        status: 'active',
        accessPolicy: 'roles',
        permissions: ['neodns.zone.read', 'neodns.record.read'],
      },
    ];
  },
  async createApplication(_organizationId, input) {
    return {
      id: `app-${Date.now()}`,
      slug: input.slug,
      name: input.name,
      description: input.description,
      status: 'active',
      accessPolicy: input.accessPolicy,
      permissions: input.permissions,
    };
  },
  async updateApplication(_organizationId, applicationId, input) {
    return {
      id: applicationId,
      slug: 'demo',
      name: input.name,
      description: input.description,
      status: 'active',
      accessPolicy: input.accessPolicy,
      permissions: [],
    };
  },
  async listClients() {
    return [];
  },
  async createClient(_organizationId, _applicationId, input) {
    return {
      id: `client-${Date.now()}`,
      clientId: input.clientId,
      clientType: input.clientType,
      redirectUris: input.redirectUris,
      postLogoutUris: input.postLogoutUris,
      allowedScopes: input.allowedScopes,
      requirePkce: input.requirePkce,
      secret: input.clientType === 'confidential' ? 'demo-secret' : undefined,
    };
  },
};
