export type Organization = {
  id: string;
  name: string;
  slug: string;
};

export type MemberStatus = 'active' | 'invited' | 'suspended';

export type Member = {
  id: string;
  name: string;
  email: string;
  status: MemberStatus;
};

export type Invitation = {
  id: string;
  email: string;
};

export type AuthSession = {
  identityId: string;
  organizationId: string | null;
};

export interface ApiClient {
  currentSession(): Promise<AuthSession | null>;
  login(email: string, password: string): Promise<void>;
  logout(): Promise<void>;
  requestPasswordReset(email: string): Promise<void>;
  confirmPasswordReset(token: string, password: string): Promise<void>;
  listOrganizations(): Promise<Organization[]>;
  listMembers(organizationId: string): Promise<Member[]>;
  listInvitations(organizationId: string): Promise<Invitation[]>;
  invite(organizationId: string, email: string): Promise<void>;
  revoke(organizationId: string, invitationId: string): Promise<void>;
}
