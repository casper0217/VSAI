import type {
  BookingVisibility,
  MeetingRoom,
  RoomAvailability,
  RoomBooking,
  SyntheticUser,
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
  await apiRequest<{ authenticated: boolean }>("/api/auth/logout", { method: "POST" });
}

export async function fetchCurrentUser(): Promise<SyntheticUser | null> {
  try {
    const data = await apiRequest<{ authenticated: boolean; user: SyntheticUser }>("/api/auth/me");
    return data.authenticated ? data.user : null;
  } catch {
    return null;
  }
}

export async function fetchRooms(): Promise<MeetingRoom[]> {
  const data = await apiRequest<{ rooms: MeetingRoom[]; count: number }>("/api/rooms");
  return data.rooms;
}

export async function fetchAvailability(roomId: number, date: string): Promise<RoomAvailability> {
  return apiRequest<RoomAvailability>(`/api/rooms/${roomId}/availability?date=${encodeURIComponent(date)}`);
}

export async function createBooking(input: {
  room_id: number;
  booking_date: string;
  start_hour: number;
  end_hour: number;
  title: string;
  visibility: BookingVisibility;
  attendee_count: number;
}): Promise<RoomBooking> {
  const data = await apiRequest<{ booking: RoomBooking }>("/api/bookings", {
    method: "POST",
    body: JSON.stringify(input),
  });
  return data.booking;
}

export async function decideBooking(
  bookingId: number,
  decision: "approved" | "rejected",
  note: string
): Promise<RoomBooking> {
  const data = await apiRequest<{ booking: RoomBooking }>(`/api/bookings/${bookingId}/decision`, {
    method: "POST",
    body: JSON.stringify({ decision, note }),
  });
  return data.booking;
}

export async function cancelBooking(bookingId: number): Promise<RoomBooking> {
  const data = await apiRequest<{ booking: RoomBooking }>(`/api/bookings/${bookingId}/cancel`, {
    method: "POST",
  });
  return data.booking;
}

export async function fetchPersonalSchedule(): Promise<RoomBooking[]> {
  const data = await apiRequest<{ bookings: RoomBooking[]; count: number }>("/api/schedules/personal");
  return data.bookings;
}

export async function fetchTeamSchedule(): Promise<RoomBooking[]> {
  const data = await apiRequest<{ bookings: RoomBooking[]; count: number }>("/api/schedules/team");
  return data.bookings;
}

export async function fetchPendingApprovals(): Promise<RoomBooking[]> {
  const data = await apiRequest<{ pending_bookings: RoomBooking[]; count: number }>("/api/approvals/pending");
  return data.pending_bookings;
}
