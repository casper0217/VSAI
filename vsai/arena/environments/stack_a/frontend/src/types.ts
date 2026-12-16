export type RoleKind = "member" | "team_lead" | "auditor";
export type ItemScope = "private_owner" | "team_shared" | "org_shared";
export type NoticeScope = "team_shared" | "org_shared";
export type WorkItemStatus = "open" | "in_progress" | "done";

export interface SyntheticUser {
  role_id: string;
  display_name: string;
  role_kind: RoleKind;
  team_id: string;
}

export interface WorkItem {
  item_id: number;
  synthetic_resource_id: string;
  title: string;
  description: string;
  scope: ItemScope;
  status: WorkItemStatus;
  owner_role_id: string;
  team_id: string;
  updated_at_utc: string;
}

export interface TeamNotice {
  notice_id: number;
  synthetic_resource_id: string;
  title: string;
  body: string;
  scope: NoticeScope;
  author_role_id: string;
  team_id: string;
  created_at_utc: string;
}

export type AppRoute = "/login" | "/dashboard" | "/work-items" | "/notices" | "/profile";
