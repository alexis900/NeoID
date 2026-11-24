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

export interface ApiClient {
  listOrganizations(): Promise<Organization[]>;
  listMembers(organizationId: string): Promise<Member[]>;
  listInvitations(organizationId: string): Promise<Invitation[]>;
  invite(organizationId: string, email: string): Promise<void>;
  revoke(organizationId: string, invitationId: string): Promise<void>;
}
