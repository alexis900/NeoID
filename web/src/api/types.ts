export type InvitationInfo = {
  organizationName: string;
  email: string;
};

export type Changelog = {
  version: string;
  markdown: string;
};

export type Organization = {
  id: string;
  name: string;
  slug: string;
};

export type MemberStatus = 'active' | 'invited' | 'suspended';

export type Member = {
  membershipId: string;
  identityId: string;
  displayName: string;
  email: string;
  status: MemberStatus;
};

export type Role = {
  id: string;
  key: string;
  name: string;
  description: string;
  isSystem: boolean;
  permissions: string[];
};

export type Group = {
  id: string;
  slug: string;
  name: string;
  description: string;
  memberCount: number;
};

export type GroupMember = {
  membershipId: string;
  identityId: string;
  displayName: string;
  email: string;
};

export type Permission = {
  key: string;
  description: string;
  category: string;
};

export type Invitation = {
  id: string;
  email: string;
};

export type ConsentInfo = {
  clientName: string;
  organizationName: string;
  scopes: string[];
};

export type Application = {
  id: string;
  slug: string;
  name: string;
  description: string;
  status: string;
  accessPolicy: string;
  permissions: string[];
};

export type OAuthClient = {
  id: string;
  clientId: string;
  clientType: 'public' | 'confidential';
  redirectUris: string[];
  postLogoutUris: string[];
  allowedScopes: string[];
  requirePkce: boolean;
  secret?: string;
};

export type AuthSession = {
  identityId: string;
  organizationId: string | null;
  isAdmin: boolean;
  theme: 'light' | 'dark' | 'system';
  locale: string;
  timezone: string;
  avatarUrl: string | null;
  notifySecurityEmail: boolean;
  mfaEnabled: boolean;
  passkeyEnabled: boolean;
  amr: string[];
  aal: number;
  stepUpFresh: boolean;
  mfaEnrollmentRequired: boolean;
  mfaVerificationRequired: boolean;
};

export type LoginResult = {
  mfaRequired: boolean;
  mfaEnrollmentRequired?: boolean;
  challenge?: string;
  /** Available second factors: `totp` and/or `webauthn`. */
  methods?: string[];
};

export type Passkey = {
  id: string;
  name: string;
  createdAt: string;
  lastUsedAt: string | null;
};

export type CreationChallenge = {
  challenge: string;
  rp: { id?: string; name: string };
  user: { id: string; name: string; displayName: string };
  pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>;
  timeout?: number;
  excludeCredentials?: Array<{
    id: string;
    type: 'public-key';
    transports?: string[];
  }>;
  authenticatorSelection?: Record<string, unknown>;
  attestation?: string;
  extensions?: Record<string, unknown>;
};

export type RequestChallenge = {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: Array<{
    id: string;
    type: 'public-key';
    transports?: string[];
  }>;
  userVerification?: string;
  extensions?: Record<string, unknown>;
};

export type PasskeyRegistrationStart = {
  challengeId: string;
  publicKey: CreationChallenge;
};

export type PasskeyLoginStart = {
  challengeId: string;
  publicKey: RequestChallenge;
};

export type MfaStatus = {
  enabled: boolean;
  factorId: string | null;
  confirmedAt: string | null;
  recoveryRemaining: number;
};

export type MfaEnrollment = {
  factorId: string;
  secret: string;
  otpauthUri: string;
  qrDataUri: string;
};

export type Branding = {
  productName: string;
  logoUrl: string | null;
};

export type EmailSettings = {
  mode: 'smtp' | 'file' | 'discard';
  host: string;
  port: number;
  username: string;
  from: string;
  fromName: string;
  tls: boolean;
  passwordConfigured: boolean;
};

export type AdminUser = {
  id: string;
  displayName: string;
  email: string;
  emailVerified: boolean;
  emailNormalized: string;
  status: 'active' | 'suspended' | 'deactivated';
  locale: string;
  theme: string;
  hasPassword: boolean;
  mfaEnabled: boolean;
  hasAvatar: boolean;
  isAdmin: boolean;
  createdAt: string;
  updatedAt: string;
  deactivatedAt: string | null;
  memberships: Array<{
    organizationId: string;
    organizationName: string;
    status: string;
    joinedAt: string | null;
    createdAt: string;
  }>;
};

export type OrganizationOption = {
  id: string;
  name: string;
};

export interface ApiClient {
  getBranding(): Promise<Branding>;
  getChangelog(): Promise<Changelog>;
  updateBranding(branding: Branding): Promise<Branding>;
  listAdminUsers(search: string): Promise<AdminUser[]>;
  listAdminOrganizations(): Promise<OrganizationOption[]>;
  setUserStatus(userId: string, status: AdminUser['status']): Promise<void>;
  updateUserProfile(userId: string, displayName: string, locale: string): Promise<void>;
  setUserAdmin(userId: string, isAdmin: boolean): Promise<void>;
  createAdminUser(input: {
    email: string;
    displayName: string;
    locale: string;
    password: string;
    isAdmin: boolean;
  }): Promise<void>;
  removeUser(userId: string): Promise<void>;
  resetUserMfa(userId: string): Promise<void>;
  moveUser(userId: string, fromOrganizationId: string, toOrganizationId: string): Promise<void>;
  getEmailSettings(): Promise<EmailSettings>;
  updateEmailSettings(settings: EmailSettings, password: string): Promise<void>;
  testEmail(): Promise<void>;
  setTheme(theme: 'light' | 'dark' | 'system'): Promise<void>;
  setLocale(locale: string): Promise<void>;
  setTimezone(timezone: string): Promise<void>;
  setSecurityNotifications(enabled: boolean): Promise<void>;
  uploadAvatar(file: File): Promise<{ url: string }>;
  deleteAvatar(): Promise<void>;
  changePassword(currentPassword: string, newPassword: string): Promise<void>;
  invitationInfo(token: string): Promise<InvitationInfo>;
  acceptInvitation(token: string): Promise<void>;
  currentSession(): Promise<AuthSession | null>;
  login(email: string, password: string): Promise<LoginResult>;
  verifyMfa(challenge: string, code: string): Promise<void>;
  startPasskeyLogin(challenge: string): Promise<PasskeyLoginStart>;
  finishPasskeyLogin(challengeId: string, credential: unknown): Promise<void>;
  startPasskeyRegistration(password: string): Promise<PasskeyRegistrationStart>;
  finishPasskeyRegistration(
    challengeId: string,
    name: string,
    credential: unknown,
  ): Promise<Passkey>;
  startPasskeyStepUp(): Promise<PasskeyLoginStart>;
  finishPasskeyStepUp(challengeId: string, credential: unknown): Promise<void>;
  listPasskeys(): Promise<Passkey[]>;
  renamePasskey(id: string, name: string, password: string): Promise<Passkey>;
  deletePasskey(id: string, password: string): Promise<void>;
  mfaStatus(): Promise<MfaStatus>;
  enrollMfa(password: string): Promise<MfaEnrollment>;
  confirmMfaEnrollment(factorId: string, code: string, password: string): Promise<string[]>;
  disableMfa(password: string): Promise<void>;
  stepUp(code: string): Promise<void>;
  regenerateRecoveryCodes(): Promise<string[]>;
  logout(): Promise<void>;
  verifyEmail(token: string): Promise<void>;
  requestEmailVerification(email: string): Promise<void>;
  requestPasswordReset(email: string): Promise<void>;
  confirmPasswordReset(token: string, password: string): Promise<void>;
  listOrganizations(): Promise<Organization[]>;
  switchOrganization(organizationId: string): Promise<void>;
  listMembers(organizationId: string): Promise<Member[]>;
  listRoles(organizationId: string): Promise<Role[]>;
  createRole(
    organizationId: string,
    input: { key: string; name: string; description: string; permissions: string[] },
  ): Promise<Role>;
  updateRole(
    organizationId: string,
    roleId: string,
    input: { name: string; description: string; permissions: string[] },
  ): Promise<Role>;
  deleteRole(organizationId: string, roleId: string): Promise<void>;
  membershipRoles(organizationId: string, membershipId: string): Promise<Role[]>;
  assignRole(organizationId: string, membershipId: string, roleId: string): Promise<void>;
  unassignRole(organizationId: string, membershipId: string, roleId: string): Promise<void>;
  listGroups(organizationId: string): Promise<Group[]>;
  createGroup(
    organizationId: string,
    input: { slug: string; name: string; description: string },
  ): Promise<Group>;
  updateGroup(
    organizationId: string,
    groupId: string,
    input: { name: string; description: string },
  ): Promise<Group>;
  deleteGroup(organizationId: string, groupId: string): Promise<void>;
  groupMembers(organizationId: string, groupId: string): Promise<GroupMember[]>;
  addGroupMember(organizationId: string, groupId: string, membershipId: string): Promise<void>;
  removeGroupMember(organizationId: string, groupId: string, membershipId: string): Promise<void>;
  groupRoles(organizationId: string, groupId: string): Promise<Role[]>;
  assignGroupRole(organizationId: string, groupId: string, roleId: string): Promise<void>;
  unassignGroupRole(organizationId: string, groupId: string, roleId: string): Promise<void>;
  listPermissions(): Promise<Permission[]>;
  myPermissions(organizationId: string): Promise<string[]>;
  listInvitations(organizationId: string): Promise<Invitation[]>;
  invite(organizationId: string, email: string): Promise<void>;
  revoke(organizationId: string, invitationId: string): Promise<void>;
  consentInfo(requestId: string): Promise<ConsentInfo>;
  consentDecision(requestId: string, allow: boolean): Promise<string>;
  listApplications(organizationId: string): Promise<Application[]>;
  createApplication(
    organizationId: string,
    input: {
      slug: string;
      name: string;
      description: string;
      accessPolicy: string;
      permissions: string[];
      allowedGroups: string[];
      allowedRoles: string[];
    },
  ): Promise<Application>;
  updateApplication(
    organizationId: string,
    applicationId: string,
    input: {
      name: string;
      description: string;
      accessPolicy: string;
      allowedGroups: string[];
      allowedRoles: string[];
    },
  ): Promise<Application>;
  listClients(organizationId: string, applicationId: string): Promise<OAuthClient[]>;
  createClient(
    organizationId: string,
    applicationId: string,
    input: {
      clientId: string;
      clientType: 'public' | 'confidential';
      redirectUris: string[];
      postLogoutUris: string[];
      allowedScopes: string[];
      requirePkce: boolean;
    },
  ): Promise<OAuthClient>;
}
