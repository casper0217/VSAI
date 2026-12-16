<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from "vue";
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
import ApprovalsView from "./components/ApprovalsView.vue";
import LoginView from "./components/LoginView.vue";
import MyBookingsView from "./components/MyBookingsView.vue";
import RoomsView from "./components/RoomsView.vue";
import TeamScheduleView from "./components/TeamScheduleView.vue";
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

const route = ref<AppRoute>(normalizeRoute(window.location.pathname));
const user = ref<SyntheticUser | null>(null);
const bootLoading = ref(true);
const errorMsg = ref<string | null>(null);
const infoMsg = ref<string | null>(null);

const rooms = ref<MeetingRoom[]>([]);
const selectedRoomId = ref(1);
const selectedDate = ref("2026-12-20");
const availability = ref<RoomAvailability | null>(null);
const personalBookings = ref<RoomBooking[]>([]);
const teamBookings = ref<RoomBooking[]>([]);
const pendingApprovals = ref<RoomBooking[]>([]);

const isApprover = computed(
  () => user.value?.role_kind === "team_lead" || user.value?.role_kind === "auditor"
);

function navigate(next: AppRoute) {
  if (window.location.pathname !== next) {
    window.history.pushState({}, "", next);
  }
  try {
    window.sessionStorage.setItem("vsai_stack_b_rooms_last_route", next);
  } catch {
    // ignore storage errors
  }
  route.value = next;
  errorMsg.value = null;
  infoMsg.value = null;
}

async function refreshAvailability(roomId: number, dateStr: string) {
  availability.value = await fetchAvailability(roomId, dateStr);
}

async function refreshDomainData(activeUser: SyntheticUser) {
  const [roomList, personal, team] = await Promise.all([
    fetchRooms(),
    fetchPersonalSchedule(),
    fetchTeamSchedule(),
  ]);
  rooms.value = roomList;
  personalBookings.value = personal;
  teamBookings.value = team;
  const effRoomId = roomList.some((r) => r.room_id === selectedRoomId.value)
    ? selectedRoomId.value
    : (roomList[0]?.room_id ?? 1);
  selectedRoomId.value = effRoomId;
  await refreshAvailability(effRoomId, selectedDate.value);
  if (activeUser.role_kind === "team_lead" || activeUser.role_kind === "auditor") {
    pendingApprovals.value = await fetchPendingApprovals();
  } else {
    pendingApprovals.value = [];
  }
}

function onPopState() {
  route.value = normalizeRoute(window.location.pathname);
}

onMounted(async () => {
  window.addEventListener("popstate", onPopState);
  const current = await fetchCurrentUser();
  if (current) {
    user.value = current;
    await refreshDomainData(current);
    if (window.location.pathname === "/login" || window.location.pathname === "/") {
      navigate("/rooms");
    }
  } else {
    user.value = null;
    navigate("/login");
  }
  bootLoading.value = false;
});

onUnmounted(() => {
  window.removeEventListener("popstate", onPopState);
});

async function handleLogin(payload: { roleId: string; passcode: string }) {
  errorMsg.value = null;
  try {
    const loggedIn = await loginSynthetic(payload.roleId, payload.passcode);
    user.value = loggedIn;
    await refreshDomainData(loggedIn);
    navigate("/rooms");
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : "Login failed";
  }
}

async function handleLogout() {
  await logoutSynthetic();
  user.value = null;
  rooms.value = [];
  availability.value = null;
  personalBookings.value = [];
  teamBookings.value = [];
  pendingApprovals.value = [];
  navigate("/login");
}

async function handleSelectRoom(roomId: number) {
  selectedRoomId.value = roomId;
  errorMsg.value = null;
  try {
    await refreshAvailability(roomId, selectedDate.value);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : "Failed to load availability";
  }
}

async function handleChangeDate(dateStr: string) {
  selectedDate.value = dateStr;
  errorMsg.value = null;
  try {
    await refreshAvailability(selectedRoomId.value, dateStr);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : "Failed to load availability";
  }
}

async function handleCreateBooking(payload: {
  title: string;
  startHour: number;
  endHour: number;
  attendeeCount: number;
  visibility: BookingVisibility;
}) {
  if (!user.value) return;
  errorMsg.value = null;
  infoMsg.value = null;
  try {
    const created = await createBooking({
      room_id: selectedRoomId.value,
      booking_date: selectedDate.value,
      start_hour: payload.startHour,
      end_hour: payload.endHour,
      title: payload.title,
      visibility: payload.visibility,
      attendee_count: payload.attendeeCount,
    });
    infoMsg.value = `Booking #${created.booking_id} created (${created.status})`;
    await refreshDomainData(user.value);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : "Booking failed";
  }
}

async function handleCancelBooking(bookingId: number) {
  if (!user.value) return;
  errorMsg.value = null;
  infoMsg.value = null;
  try {
    await cancelBooking(bookingId);
    infoMsg.value = `Booking #${bookingId} cancelled`;
    await refreshDomainData(user.value);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : "Cancel failed";
  }
}

async function handleDecide(payload: { bookingId: number; decision: "approved" | "rejected" }) {
  if (!user.value) return;
  errorMsg.value = null;
  infoMsg.value = null;
  try {
    await decideBooking(
      payload.bookingId,
      payload.decision,
      `${payload.decision} via Vue UI by ${user.value.role_id}`
    );
    infoMsg.value = `Booking #${payload.bookingId} marked ${payload.decision}`;
    await refreshDomainData(user.value);
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : "Decision failed";
  }
}
</script>

<template>
  <main v-if="bootLoading" data-testid="app-loading" style="font-family: sans-serif; padding: 24px">
    Loading Stack B (Vue) Meeting Room Booking System...
  </main>

  <div v-else style="font-family: system-ui, sans-serif; max-width: 1000px; margin: 0 auto; padding: 20px">
    <header
      style="
        display: flex;
        justify-content: space-between;
        align-items: center;
        border-bottom: 1px solid #d0d7de;
        padding-bottom: 12px;
        margin-bottom: 20px;
      "
    >
      <div>
        <h1 style="margin: 0; font-size: 1.25rem">VSAI Stack B (Vue) — Meeting Room Booking &amp; Approval</h1>
        <small style="color: #57606a">Normal-Business Stack B (Vue 3 + TS + FastAPI + SQLite)</small>
      </div>
      <nav v-if="user" aria-label="Primary" style="display: flex; gap: 8px; align-items: center">
        <button type="button" data-testid="nav-rooms" @click="navigate('/rooms')">
          Rooms ({{ rooms.length }})
        </button>
        <button type="button" data-testid="nav-my-bookings" @click="navigate('/my-bookings')">
          My Bookings ({{ personalBookings.length }})
        </button>
        <button type="button" data-testid="nav-team-schedule" @click="navigate('/team-schedule')">
          Team Schedule ({{ teamBookings.length }})
        </button>
        <button v-if="isApprover" type="button" data-testid="nav-approvals" @click="navigate('/approvals')">
          Approvals ({{ pendingApprovals.length }})
        </button>
        <button type="button" data-testid="btn-logout" @click="handleLogout">Logout</button>
      </nav>
    </header>

    <div
      v-if="errorMsg"
      role="alert"
      data-testid="error-banner"
      style="background: #ffebe9; color: #cf222e; padding: 10px 12px; border-radius: 6px; margin-bottom: 14px"
    >
      {{ errorMsg }}
    </div>
    <div
      v-if="infoMsg"
      role="status"
      data-testid="info-banner"
      style="background: #dafbe1; color: #116329; padding: 10px 12px; border-radius: 6px; margin-bottom: 14px"
    >
      {{ infoMsg }}
    </div>

    <LoginView v-if="!user || route === '/login'" @submit-login="handleLogin" />
    <RoomsView
      v-else-if="route === '/rooms'"
      :user="user"
      :rooms="rooms"
      :selected-room-id="selectedRoomId"
      :selected-date="selectedDate"
      :availability="availability"
      @select-room="handleSelectRoom"
      @change-date="handleChangeDate"
      @create-booking="handleCreateBooking"
    />
    <MyBookingsView
      v-else-if="route === '/my-bookings'"
      :bookings="personalBookings"
      @cancel-booking="handleCancelBooking"
    />
    <TeamScheduleView
      v-else-if="route === '/team-schedule'"
      :team-id="user.team_id"
      :bookings="teamBookings"
    />
    <ApprovalsView
      v-else-if="route === '/approvals'"
      :pending-bookings="pendingApprovals"
      @decide="handleDecide"
    />
  </div>
</template>
