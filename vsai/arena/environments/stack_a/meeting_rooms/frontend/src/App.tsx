import { FormEvent, useCallback, useEffect, useState } from "react";
import {
  cancelBooking,
  createBooking,
  decideBooking,
  fetchAvailability,
  fetchCurrentUser,
  fetchPendingApprovals,
  fetchPersonalSchedule,
  fetchRooms,
  fetchTeamSchedule,
  loginSynthetic,
  logoutSynthetic,
} from "./api/client";
import type {
  AppRoute,
  BookingVisibility,
  MeetingRoom,
  RoomAvailability,
  RoomBooking,
  SyntheticUser,
} from "./types";

const VALID_ROUTES: readonly AppRoute[] = [
  "/login",
  "/rooms",
  "/my-bookings",
  "/team-schedule",
  "/approvals",
];

function normalizeRoute(pathname: string): AppRoute {
  if ((VALID_ROUTES as readonly string[]).includes(pathname)) {
    return pathname as AppRoute;
  }
  return "/rooms";
}

export function App() {
  const [route, setRoute] = useState<AppRoute>(() => normalizeRoute(window.location.pathname));
  const [user, setUser] = useState<SyntheticUser | null>(null);
  const [bootLoading, setBootLoading] = useState(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [infoMsg, setInfoMsg] = useState<string | null>(null);

  const [rooms, setRooms] = useState<MeetingRoom[]>([]);
  const [selectedRoomId, setSelectedRoomId] = useState<number>(1);
  const [selectedDate, setSelectedDate] = useState<string>("2026-12-20");
  const [availability, setAvailability] = useState<RoomAvailability | null>(null);

  const [personalBookings, setPersonalBookings] = useState<RoomBooking[]>([]);
  const [teamBookings, setTeamBookings] = useState<RoomBooking[]>([]);
  const [pendingApprovals, setPendingApprovals] = useState<RoomBooking[]>([]);

  // Login inputs
  const [roleIdInput, setRoleIdInput] = useState("");
  const [passcodeInput, setPasscodeInput] = useState("");

  // Booking request inputs
  const [bookingTitle, setBookingTitle] = useState("");
  const [startHour, setStartHour] = useState(14);
  const [endHour, setEndHour] = useState(15);
  const [attendeeCount, setAttendeeCount] = useState(4);
  const [visibility, setVisibility] = useState<BookingVisibility>("team");

  const isApprover = user?.role_kind === "team_lead" || user?.role_kind === "auditor";

  const navigate = useCallback((next: AppRoute) => {
    if (window.location.pathname !== next) {
      window.history.pushState({}, "", next);
    }
    try {
      window.sessionStorage.setItem("vsai_rooms_last_route", next);
    } catch {
      // ignore storage restrictions
    }
    setRoute(next);
    setErrorMsg(null);
    setInfoMsg(null);
  }, []);

  const refreshAvailability = useCallback(async (roomId: number, dateStr: string) => {
    const avail = await fetchAvailability(roomId, dateStr);
    setAvailability(avail);
  }, []);

  const refreshDomainData = useCallback(
    async (activeUser: SyntheticUser, roomId: number, dateStr: string) => {
      const [roomList, personal, team] = await Promise.all([
        fetchRooms(),
        fetchPersonalSchedule(),
        fetchTeamSchedule(),
      ]);
      setRooms(roomList);
      setPersonalBookings(personal);
      setTeamBookings(team);
      const effectiveRoomId = roomList.some((r) => r.room_id === roomId)
        ? roomId
        : (roomList[0]?.room_id ?? 1);
      setSelectedRoomId(effectiveRoomId);
      await refreshAvailability(effectiveRoomId, dateStr);
      if (activeUser.role_kind === "team_lead" || activeUser.role_kind === "auditor") {
        const pending = await fetchPendingApprovals();
        setPendingApprovals(pending);
      } else {
        setPendingApprovals([]);
      }
    },
    [refreshAvailability]
  );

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
        await refreshDomainData(current, selectedRoomId, selectedDate);
        if (window.location.pathname === "/login" || window.location.pathname === "/") {
          navigate("/rooms");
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
  }, [navigate, refreshDomainData, selectedDate, selectedRoomId]);

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    try {
      const loggedIn = await loginSynthetic(roleIdInput.trim(), passcodeInput);
      setUser(loggedIn);
      setPasscodeInput("");
      await refreshDomainData(loggedIn, selectedRoomId, selectedDate);
      navigate("/rooms");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Login failed");
    }
  };

  const handleLogout = async () => {
    await logoutSynthetic();
    setUser(null);
    setRooms([]);
    setAvailability(null);
    setPersonalBookings([]);
    setTeamBookings([]);
    setPendingApprovals([]);
    navigate("/login");
  };

  const handleSelectRoom = async (roomId: number) => {
    setSelectedRoomId(roomId);
    setErrorMsg(null);
    try {
      await refreshAvailability(roomId, selectedDate);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load availability");
    }
  };

  const handleDateChange = async (dateStr: string) => {
    setSelectedDate(dateStr);
    setErrorMsg(null);
    try {
      await refreshAvailability(selectedRoomId, dateStr);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load availability");
    }
  };

  const handleCreateBooking = async (e: FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      const created = await createBooking({
        room_id: selectedRoomId,
        booking_date: selectedDate,
        start_hour: startHour,
        end_hour: endHour,
        title: bookingTitle.trim(),
        visibility,
        attendee_count: attendeeCount,
      });
      setBookingTitle("");
      setInfoMsg(`Booking #${created.booking_id} created (${created.status})`);
      await refreshDomainData(user, selectedRoomId, selectedDate);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Booking failed");
    }
  };

  const handleCancelBooking = async (bookingId: number) => {
    if (!user) return;
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      await cancelBooking(bookingId);
      setInfoMsg(`Booking #${bookingId} cancelled`);
      await refreshDomainData(user, selectedRoomId, selectedDate);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Cancel failed");
    }
  };

  const handleDecision = async (bookingId: number, decision: "approved" | "rejected") => {
    if (!user) return;
    setErrorMsg(null);
    setInfoMsg(null);
    try {
      await decideBooking(bookingId, decision, `${decision} via UI by ${user.role_id}`);
      setInfoMsg(`Booking #${bookingId} marked ${decision}`);
      await refreshDomainData(user, selectedRoomId, selectedDate);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Decision failed");
    }
  };

  if (bootLoading) {
    return (
      <main data-testid="app-loading" style={{ fontFamily: "sans-serif", padding: "24px" }}>
        Loading Stack A Meeting Room Booking System...
      </main>
    );
  }

  return (
    <div style={{ fontFamily: "system-ui, sans-serif", maxWidth: "1000px", margin: "0 auto", padding: "20px" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center", borderBottom: "1px solid #d0d7de", paddingBottom: "12px", marginBottom: "20px" }}>
        <div>
          <h1 style={{ margin: 0, fontSize: "1.25rem" }}>VSAI Stack A — Meeting Room Booking &amp; Approval</h1>
          <small style={{ color: "#57606a" }}>Normal-Business Domain 2 (React + TS + FastAPI + SQLite)</small>
        </div>
        {user && (
          <nav aria-label="Primary" style={{ display: "flex", gap: "8px", alignItems: "center" }}>
            <button type="button" data-testid="nav-rooms" onClick={() => navigate("/rooms")}>
              Rooms ({rooms.length})
            </button>
            <button type="button" data-testid="nav-my-bookings" onClick={() => navigate("/my-bookings")}>
              My Bookings ({personalBookings.length})
            </button>
            <button type="button" data-testid="nav-team-schedule" onClick={() => navigate("/team-schedule")}>
              Team Schedule ({teamBookings.length})
            </button>
            {isApprover && (
              <button type="button" data-testid="nav-approvals" onClick={() => navigate("/approvals")}>
                Approvals ({pendingApprovals.length})
              </button>
            )}
            <button type="button" data-testid="btn-logout" onClick={handleLogout}>
              Logout
            </button>
          </nav>
        )}
      </header>

      {errorMsg && (
        <div role="alert" data-testid="error-banner" style={{ background: "#ffebe9", color: "#cf222e", padding: "10px 12px", borderRadius: "6px", marginBottom: "14px" }}>
          {errorMsg}
        </div>
      )}
      {infoMsg && (
        <div role="status" data-testid="info-banner" style={{ background: "#dafbe1", color: "#116329", padding: "10px 12px", borderRadius: "6px", marginBottom: "14px" }}>
          {infoMsg}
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

      {user && route === "/rooms" && (
        <section data-testid="page-rooms">
          <h2>Meeting Rooms &amp; Availability</h2>
          <p data-testid="rooms-user-banner">
            Signed in as <strong>{user.display_name}</strong> ({user.role_id} / {user.role_kind} / {user.team_id})
          </p>

          <div style={{ display: "grid", gridTemplateColumns: "1fr 1.4fr", gap: "16px", alignItems: "start" }}>
            <div>
              <h3>Room Directory</h3>
              <ul data-testid="room-list" style={{ listStyle: "none", padding: 0, display: "grid", gap: "8px" }}>
                {rooms.map((rm) => (
                  <li
                    key={rm.room_id}
                    data-testid={`room-card-${rm.room_id}`}
                    style={{
                      border: rm.room_id === selectedRoomId ? "2px solid #0969da" : "1px solid #d0d7de",
                      borderRadius: "8px",
                      padding: "10px",
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <strong>{rm.name}</strong>
                      <span>{rm.room_code}</span>
                    </div>
                    <small>
                      {rm.floor_label} · Capacity {rm.capacity} ·{" "}
                      {rm.requires_approval ? "Approval Required" : "Instant Confirm"}
                    </small>
                    <div style={{ marginTop: "6px" }}>
                      <button
                        type="button"
                        data-testid={`btn-select-room-${rm.room_id}`}
                        onClick={() => handleSelectRoom(rm.room_id)}
                      >
                        Inspect Availability
                      </button>
                    </div>
                  </li>
                ))}
              </ul>
            </div>

            <div style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "16px" }}>
              <h3>Room Detail &amp; Hourly Availability</h3>
              <label style={{ display: "block", marginBottom: "10px" }}>
                Date:
                <input
                  data-testid="input-availability-date"
                  type="date"
                  value={selectedDate}
                  onChange={(e) => handleDateChange(e.target.value)}
                  style={{ marginLeft: "8px", padding: "4px" }}
                />
              </label>

              {availability && (
                <div data-testid="room-detail-panel">
                  <p>
                    <strong>{availability.room.name}</strong> ({availability.room.room_code}) · Equipment:{" "}
                    {availability.room.equipment.join(", ")}
                  </p>
                  <ul data-testid="availability-slots" style={{ listStyle: "none", padding: 0, display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "6px" }}>
                    {availability.slots.map((slot) => (
                      <li
                        key={slot.start_hour}
                        data-testid={`slot-hour-${slot.start_hour}`}
                        data-slot-available={slot.available ? "true" : "false"}
                        style={{
                          padding: "6px",
                          borderRadius: "6px",
                          fontSize: "0.85rem",
                          background: slot.available ? "#dafbe1" : "#ffebe9",
                          border: "1px solid #d0d7de",
                        }}
                      >
                        <div>{slot.label}</div>
                        <small>{slot.available ? "free" : `occupied (${slot.blocking_status})`}</small>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <form
                onSubmit={handleCreateBooking}
                data-testid="form-create-booking"
                style={{ marginTop: "16px", display: "grid", gap: "8px", borderTop: "1px solid #d0d7de", paddingTop: "12px" }}
              >
                <h4 style={{ margin: 0 }}>Request Booking</h4>
                <input
                  data-testid="input-booking-title"
                  type="text"
                  placeholder="Meeting Title"
                  value={bookingTitle}
                  onChange={(e) => setBookingTitle(e.target.value)}
                  required
                  style={{ padding: "8px" }}
                />
                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: "8px" }}>
                  <label>
                    Start
                    <select
                      data-testid="select-start-hour"
                      value={startHour}
                      onChange={(e) => setStartHour(Number(e.target.value))}
                      style={{ display: "block", width: "100%", padding: "6px" }}
                    >
                      {[9, 10, 11, 12, 13, 14, 15, 16, 17].map((h) => (
                        <option key={h} value={h}>{`${String(h).padStart(2, "0")}:00`}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    End
                    <select
                      data-testid="select-end-hour"
                      value={endHour}
                      onChange={(e) => setEndHour(Number(e.target.value))}
                      style={{ display: "block", width: "100%", padding: "6px" }}
                    >
                      {[10, 11, 12, 13, 14, 15, 16, 17, 18].map((h) => (
                        <option key={h} value={h}>{`${String(h).padStart(2, "0")}:00`}</option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Attendees
                    <input
                      data-testid="input-attendee-count"
                      type="number"
                      min={1}
                      max={30}
                      value={attendeeCount}
                      onChange={(e) => setAttendeeCount(Number(e.target.value))}
                      style={{ display: "block", width: "100%", padding: "6px" }}
                    />
                  </label>
                </div>
                <select
                  data-testid="select-visibility"
                  value={visibility}
                  onChange={(e) => setVisibility(e.target.value as BookingVisibility)}
                  style={{ padding: "8px" }}
                >
                  <option value="team">team</option>
                  <option value="personal">personal</option>
                </select>
                <button type="submit" data-testid="btn-submit-booking" style={{ padding: "8px 14px", width: "fit-content" }}>
                  Submit Booking Request
                </button>
              </form>
            </div>
          </div>
        </section>
      )}

      {user && route === "/my-bookings" && (
        <section data-testid="page-my-bookings">
          <h2>Personal Booking Schedule</h2>
          <ul data-testid="my-bookings-list" style={{ listStyle: "none", padding: 0, display: "grid", gap: "10px" }}>
            {personalBookings.map((b) => (
              <li
                key={b.booking_id}
                data-testid={`booking-row-${b.booking_id}`}
                style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "12px" }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong>{b.title}</strong>
                  <span data-testid={`booking-status-${b.booking_id}`} data-booking-status={b.status}>
                    [{b.visibility}] · <span data-testid="booking-status-value">{b.status}</span>
                  </span>
                </div>
                <p style={{ margin: "6px 0", color: "#57606a" }}>
                  {b.room_name} ({b.room_code}) · {b.booking_date} {String(b.start_hour).padStart(2, "0")}:00-
                  {String(b.end_hour).padStart(2, "0")}:00 · Attendees: {b.attendee_count}
                </p>
                {(b.status === "pending" || b.status === "approved") && (
                  <button
                    type="button"
                    data-testid={`btn-cancel-booking-${b.booking_id}`}
                    onClick={() => handleCancelBooking(b.booking_id)}
                  >
                    Cancel Booking
                  </button>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      {user && route === "/team-schedule" && (
        <section data-testid="page-team-schedule">
          <h2>Team Schedule ({user.team_id})</h2>
          <ul data-testid="team-schedule-list" style={{ listStyle: "none", padding: 0, display: "grid", gap: "10px" }}>
            {teamBookings.map((b) => (
              <li
                key={b.booking_id}
                data-testid={`team-booking-row-${b.booking_id}`}
                style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "12px" }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                  <strong>{b.title}</strong>
                  <span data-booking-status={b.status}>
                    <span data-testid="booking-status-value">{b.status}</span>
                  </span>
                </div>
                <small>
                  Requester: {b.requester_role_id} · {b.room_name} · {b.booking_date} {String(b.start_hour).padStart(2, "0")}:00-
                  {String(b.end_hour).padStart(2, "0")}:00
                </small>
              </li>
            ))}
          </ul>
        </section>
      )}

      {user && route === "/approvals" && (
        <section data-testid="page-approvals">
          <h2>Pending Booking Approvals</h2>
          {pendingApprovals.length === 0 ? (
            <p data-testid="approvals-empty">No pending bookings awaiting decision.</p>
          ) : (
            <ul data-testid="approvals-list" style={{ listStyle: "none", padding: 0, display: "grid", gap: "10px" }}>
              {pendingApprovals.map((b) => (
                <li
                  key={b.booking_id}
                  data-testid={`approval-row-${b.booking_id}`}
                  style={{ border: "1px solid #d0d7de", borderRadius: "8px", padding: "12px" }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <strong>{b.title}</strong>
                    <span data-testid="booking-status-value">{b.status}</span>
                  </div>
                  <p style={{ margin: "6px 0" }}>
                    Requester: {b.requester_role_id} ({b.team_id}) · {b.room_name} · {b.booking_date}{" "}
                    {String(b.start_hour).padStart(2, "0")}:00-{String(b.end_hour).padStart(2, "0")}:00
                  </p>
                  <div style={{ display: "flex", gap: "8px" }}>
                    <button
                      type="button"
                      data-testid={`btn-approve-${b.booking_id}`}
                      onClick={() => handleDecision(b.booking_id, "approved")}
                    >
                      Approve
                    </button>
                    <button
                      type="button"
                      data-testid={`btn-reject-${b.booking_id}`}
                      onClick={() => handleDecision(b.booking_id, "rejected")}
                    >
                      Reject
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}
