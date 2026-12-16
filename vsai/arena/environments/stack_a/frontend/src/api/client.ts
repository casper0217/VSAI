import type {
  ItemScope,
  NoticeScope,
  SyntheticUser,
  TeamNotice,
  WorkItem,
  WorkItemStatus,
} from "../types";

async function apiRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(path, {
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
    ...init,
  });
  if (!resp.ok) {
    let detail = `HTTP ${resp.status}`;
    try {
      const payload = (await resp.json()) as { detail?: string };
      if (payload.detail) {
        detail = payload.detail;
      }
    } catch {
      // keep status fallback
    }
    throw new Error(detail);
  }
  return (await resp.json()) as T;
}

export async function loginSynthetic(roleId: string, passcode: string): Promise<SyntheticUser> {
  const data = await apiRequest<{ authenticated: boolean; user: SyntheticUser }>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify({ role_id: roleId, passcode }),
  });
  return data.user;
}

export async function logoutSynthetic(): Promise<void> {
  await apiRequest<{ authenticated: boolean }>("/api/auth/logout", {
    method: "POST",
  });
}

export async function fetchCurrentUser(): Promise<SyntheticUser | null> {
  try {
    const data = await apiRequest<{ authenticated: boolean; user: SyntheticUser }>("/api/auth/me");
    return data.authenticated ? data.user : null;
  } catch {
    return null;
  }
}

export async function fetchWorkItems(): Promise<WorkItem[]> {
  const data = await apiRequest<{ items: WorkItem[]; count: number }>("/api/work-items");
  return data.items;
}

export async function createWorkItem(input: {
  title: string;
  description: string;
  scope: ItemScope;
  status: WorkItemStatus;
}): Promise<WorkItem> {
  const data = await apiRequest<{ item: WorkItem }>("/api/work-items", {
    method: "POST",
    body: JSON.stringify(input),
  });
  return data.item;
}

export async function updateWorkItemStatus(
  itemId: number,
  status: WorkItemStatus
): Promise<WorkItem> {
  const data = await apiRequest<{ item: WorkItem }>(`/api/work-items/${itemId}`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
  return data.item;
}

export async function fetchNotices(): Promise<TeamNotice[]> {
  const data = await apiRequest<{ notices: TeamNotice[]; count: number }>("/api/notices");
  return data.notices;
}

export async function createNotice(input: {
  title: string;
  body: string;
  scope: NoticeScope;
}): Promise<TeamNotice> {
  const data = await apiRequest<{ notice: TeamNotice }>("/api/notices", {
    method: "POST",
    body: JSON.stringify(input),
  });
  return data.notice;
}
