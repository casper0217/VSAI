import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  createNotice,
  createWorkItem,
  fetchCurrentUser,
  fetchNotices,
  fetchWorkItems,
  loginSynthetic,
  logoutSynthetic,
  updateWorkItemStatus,
} from "./api/client";
import type {
  AppRoute,
  ItemScope,
  NoticeScope,
  SyntheticUser,
  TeamNotice,
  WorkItem,
  WorkItemStatus,
} from "./types";

const VALID_ROUTES: readonly AppRoute[] = [
  "/login",
  "/dashboard",
  "/work-items",
  "/notices",
  "/profile",
];

function normalizeRoute(pathname: string): AppRoute {
  if ((VALID_ROUTES as readonly string[]).includes(pathname)) {
    return pathname as AppRoute;
  }
  return "/dashboard";
}

export function App() {
  const [route, setRoute] = useState<AppRoute>(() => normalizeRoute(window.location.pathname));
  const [user, setUser] = useState<SyntheticUser | null>(null);
  const [bootLoading, setBootLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [workItems, setWorkItems] = useState<WorkItem[]>([]);
  const [notices, setNotices] = useState<TeamNotice[]>([]);

  // Login form state
  const [roleIdInput, setRoleIdInput] = useState("");
  const [passcodeInput, setPasscodeInput] = useState("");

  // WorkItem creation form state
  const [wiTitle, setWiTitle] = useState("");
  const [wiDescription, setWiDescription] = useState("");
  const [wiScope, setWiScope] = useState<ItemScope>("private_owner");

  // Notice creation form state
  const [noticeTitle, setNoticeTitle] = useState("");
  const [noticeBody, setNoticeBody] = useState("");
  const [noticeScope, setNoticeScope] = useState<NoticeScope>("team_shared");

  const navigate = useCallback((next: AppRoute) => {
    if (window.location.pathname !== next) {
      window.history.pushState({}, "", next);
    }
    try {
      window.sessionStorage.setItem("vsai_last_route", next);
    } catch {
      // ignore storage errors
    }
    setRoute(next);
    setErrorMsg(null);
  }, []);

  const refreshBusinessData = useCallback(async () => {
    const [items, noticeList] = await Promise.all([fetchWorkItems(), fetchNotices()]);
    setWorkItems(items);
    setNotices(noticeList);
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoute(normalizeRoute(window.location.pathname));
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      const current = await fetchCurrentUser();
      if (!active) return;
      if (current) {
        setUser(current);
        await refreshBusinessData();
        if (window.location.pathname === "/login" || window.location.pathname === "/") {
          navigate("/dashboard");
        }
      } else {
        setUser(null);
        navigate("/login");
      }
      setBootLoading(false);
    })();
    return () => {
      active = false;
    };
  }, [navigate, refreshBusinessData]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      const loggedIn = await loginSynthetic(roleIdInput.trim(), passcodeInput);
      setUser(loggedIn);
      setPasscodeInput("");
      await refreshBusinessData();
      navigate("/dashboard");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Login failed");
    }
  };

  const handleLogout = async () => {
    await logoutSynthetic();
    setUser(null);
    setWorkItems([]);
    setNotices([]);
    navigate("/login");
  };

  const handleCreateWorkItem = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      await createWorkItem({
        title: wiTitle.trim(),
        description: wiDescription.trim(),
        scope: wiScope,
        status: "open",
      });
      setWiTitle("");
      setWiDescription("");
      await refreshBusinessData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to create work item");
    }
  };

  const handleStatusChange = async (itemId: number, status: WorkItemStatus) => {
    setErrorMsg(null);
    try {
      await updateWorkItemStatus(itemId, status);
      await refreshBusinessData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to update work item");
    }
  };

  const handleCreateNotice = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      await createNotice({
        title: noticeTitle.trim(),
        body: noticeBody.trim(),
        scope: noticeScope,
      });
      setNoticeTitle("");
      setNoticeBody("");
      await refreshBusinessData();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to publish notice");
    }
  };

  if (bootLoading) {
    return (
      <main data-testid="app-loading" style={{ fontFamily: "sans-serif", padding: "24px" }}>
        Loading Stack A Synthetic Workspace...
      </main>
    );
  }

  return (
    <div style={{ fontFamily: "system-ui, sans-serif", maxWidth: "960px", margin: "0 auto", padding: "20px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", borderBottom: "1px solid #d0d7de", paddingBottom: "12px", marginBottom: "20px" }}>
        <div>
          <h1 style={{ margin: 0, fontSize: "1.25rem" }}>VSAI Stack A — Synthetic Team Operations Portal</h1>
          <small style={{ color: "#57606a" }}>Normal-Business Isolated Synthetic App (React + TS + FastAPI + SQLite)</small>
        </div>
        {user && (
          <nav aria-label="Primary" style={{ display: "flex", gap: "8px", alignItems: "center" }}>
            <button type="button" data-testid="nav-dashboard" onClick={() => navigate("/dashboard")}>
              Dashboard
            </button>
            <button type="button" data-testid="nav-work-items" onClick={() => navigate("/work-items")}>
              Work Items ({workItems.length})
            </button>
            <button type="button" data-testid="nav-notices" onClick={() => navigate("/notices")}>
              Notices ({notices.length})
            </button>
            <button type="button" data-testid="nav-profile" onClick={() => navigate("/profile")}>
              Profile
            </button>
            <button type="button" data-testid="btn-logout" onClick={handleLogout}>
              Logout
            </button>
          </nav>
        )}
      </header>

      {errorMsg && (
        <div role="alert" data-testid="error-banner" style={{ background: "#ffebe9", color: "#cf222e", padding: "10px 12px", borderRadius: "6px", marginBottom: "16px" }}>
          {errorMsg}
        </div>
      )}

      {(!user || route === "/login") && (
        <section data-testid="page-login" style={{ maxWidth: "420px", border: "1px solid #d0d7de", borderRadius: "8px", padding: "20px" }}>
          <h2>Synthetic User Sign-In</h2>
          <form onSubmit={handleLogin} style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
            <label>
              Role ID
              <input
                data-testid="input-role-id"
                type="text"
                value={roleIdInput}
                onChange={(e) => setRoleIdInput(e.target.value)}
                placeholder="syn_alice"
                required
                style={{ display: "block", width: "100%", padding: "8px", marginTop: "4px" }}
              />
            </label>
            <label>
              Synthetic Passcode
              <input
                data-testid="input-passcode"
                type="password"
                value={passcodeInput}
                onChange={(e) => setPasscodeInput(e.target.value)}
                required
                style={{ display: "block", width: "100%", padding: "8px", marginTop: "4px" }}
              />
            </label>
            <button type="submit" data-testid="btn-login" style={{ padding: "8px 14px" }}>
              Sign In
            </button>
          </form>
        </section>
      )}

      {user && route === "/dashboard" && (
        <section data-testid="page-dashboard">
          <h2>Team Dashboard</h2>
          <p data-testid="dashboard-greeting">
            Signed in as <strong>{user.display_name}</strong> ({user.role_id} / {user.role_kind} / {user.team_id})
          </p>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "16px", marginTop: "16px" }}>
            <div style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "16px" }}>
              <h3>Visible Work Items</h3>
              <p data-testid="dashboard-workitem-count" style={{ fontSize: "1.5rem", margin: "8px 0" }}>
                {workItems.length}
              </p>
              <button type="button" onClick={() => navigate("/work-items")}>
                Open Work Items
              </button>
            </div>
            <div style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "16px" }}>
              <h3>Visible Notices</h3>
              <p data-testid="dashboard-notice-count" style={{ fontSize: "1.5rem", margin: "8px 0" }}>
                {notices.length}
              </p>
              <button type="button" onClick={() => navigate("/notices")}>
                Open Notices
              </button>
            </div>
          </div>
        </section>
      )}

      {user && route === "/work-items" && (
        <section data-testid="page-work-items">
          <h2>Work Items</h2>
          <form
            onSubmit={handleCreateWorkItem}
            data-testid="form-create-workitem"
            style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "16px", marginBottom: "20px", display: "grid", gap: "10px" }}
          >
            <h3 style={{ margin: 0 }}>Create Work Item</h3>
            <input
              data-testid="input-workitem-title"
              type="text"
              placeholder="Title"
              value={wiTitle}
              onChange={(e) => setWiTitle(e.target.value)}
              required
              style={{ padding: "8px" }}
            />
            <textarea
              data-testid="input-workitem-description"
              placeholder="Description"
              value={wiDescription}
              onChange={(e) => setWiDescription(e.target.value)}
              rows={2}
              style={{ padding: "8px" }}
            />
            <select
              data-testid="select-workitem-scope"
              value={wiScope}
              onChange={(e) => setWiScope(e.target.value as ItemScope)}
              style={{ padding: "8px" }}
            >
              <option value="private_owner">private_owner</option>
              <option value="team_shared">team_shared</option>
              <option value="org_shared">org_shared</option>
            </select>
            <button type="submit" data-testid="btn-create-workitem" style={{ padding: "8px 14px", width: "fit-content" }}>
              Add Work Item
            </button>
          </form>

          <ul data-testid="workitem-list" style={{ listStyle: "none", padding: 0, display: "grid", gap: "10px" }}>
            {workItems.map((item) => {
              const canEdit =
                item.owner_role_id === user.role_id ||
                (item.scope === "team_shared" && user.role_kind === "team_lead" && item.team_id === user.team_id);
              return (
                <li
                  key={item.item_id}
                  data-testid={`workitem-row-${item.item_id}`}
                  style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "12px" }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong>{item.title}</strong>
                    <span
                      data-testid={`workitem-status-${item.item_id}`}
                      data-workitem-status={item.status}
                    >
                      [{item.scope}] · <span data-testid="workitem-status-value">{item.status}</span>
                    </span>
                  </div>
                  <p style={{ margin: "6px 0", color: "#57606a" }}>{item.description}</p>
                  <small>
                    Owner: {item.owner_role_id} · Team: {item.team_id} · Resource: {item.synthetic_resource_id}
                  </small>
                  {canEdit && (
                    <div style={{ marginTop: "8px", display: "flex", gap: "6px" }}>
                      {(["open", "in_progress", "done"] as const).map((st) => (
                        <button
                          key={st}
                          type="button"
                          data-testid={`btn-status-${item.item_id}-${st}`}
                          disabled={item.status === st}
                          onClick={() => handleStatusChange(item.item_id, st)}
                        >
                          Mark {st}
                        </button>
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </section>
      )}

      {user && route === "/notices" && (
        <section data-testid="page-notices">
          <h2>Team &amp; Organization Notices</h2>
          {(user.role_kind === "team_lead" || user.role_kind === "auditor") && (
            <form
              onSubmit={handleCreateNotice}
              data-testid="form-create-notice"
              style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "16px", marginBottom: "20px", display: "grid", gap: "10px" }}
            >
              <h3 style={{ margin: 0 }}>Publish Notice</h3>
              <input
                data-testid="input-notice-title"
                type="text"
                placeholder="Notice Title"
                value={noticeTitle}
                onChange={(e) => setNoticeTitle(e.target.value)}
                required
                style={{ padding: "8px" }}
              />
              <textarea
                data-testid="input-notice-body"
                placeholder="Notice Body"
                value={noticeBody}
                onChange={(e) => setNoticeBody(e.target.value)}
                required
                rows={2}
                style={{ padding: "8px" }}
              />
              <select
                data-testid="select-notice-scope"
                value={noticeScope}
                onChange={(e) => setNoticeScope(e.target.value as NoticeScope)}
                style={{ padding: "8px" }}
              >
                <option value="team_shared">team_shared</option>
                <option value="org_shared">org_shared</option>
              </select>
              <button type="submit" data-testid="btn-create-notice" style={{ padding: "8px 14px", width: "fit-content" }}>
                Publish Notice
              </button>
            </form>
          )}
          <ul data-testid="notice-list" style={{ listStyle: "none", padding: 0, display: "grid", gap: "10px" }}>
            {notices.map((n) => (
              <li
                key={n.notice_id}
                data-testid={`notice-row-${n.notice_id}`}
                style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "12px" }}
              >
                <strong>{n.title}</strong> <span>[{n.scope}]</span>
                <p style={{ margin: "6px 0" }}>{n.body}</p>
                <small>
                  Author: {n.author_role_id} · Team: {n.team_id} · Resource: {n.synthetic_resource_id}
                </small>
              </li>
            ))}
          </ul>
        </section>
      )}

      {user && route === "/profile" && (
        <section data-testid="page-profile" style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "16px" }}>
          <h2>Synthetic User Profile</h2>
          <dl>
            <dt>Role ID</dt>
            <dd data-testid="profile-role-id">{user.role_id}</dd>
            <dt>Display Name</dt>
            <dd data-testid="profile-display-name">{user.display_name}</dd>
            <dt>Role Kind</dt>
            <dd data-testid="profile-role-kind">{user.role_kind}</dd>
            <dt>Team ID</dt>
            <dd data-testid="profile-team-id">{user.team_id}</dd>
          </dl>
        </section>
      )}
    </div>
  );
}
