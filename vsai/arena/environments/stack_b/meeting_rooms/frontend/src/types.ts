export type RoleKind = "member" | "team_lead" | "auditor";
export type BookingVisibility = "personal" | "team";
export type BookingStatus = "pending" | "approved" | "rejected" | "cancelled";

export interface SyntheticUser {
  role_id: string;
  display_name: string;
  role_kind: RoleKind;
  team_id: string;
}

export interface MeetingRoom {
  room_id: number;
  synthetic_resource_id: string;
  room_code: string;
  name: string;
  floor_label: string;
  capacity: number;
  equipment: string[];
  requires_approval: boolean;
  owner_team_id: string;
}

export interface AvailabilitySlot {
  start_hour: number;
  end_hour: number;
  label: string;
  available: boolean;
  blocking_status: BookingStatus | null;
  blocking_booking_id: number | null;
}

export interface RoomAvailability {
  room: MeetingRoom;
  date: string;
  slots: AvailabilitySlot[];
  available_hours: number[];
}

export interface RoomBooking {
  booking_id: number;
  synthetic_resource_id: string;
  room_id: number;
  room_name?: string;
  room_code?: string;
  requester_role_id: string;
  team_id: string;
  booking_date: string;
  start_hour: number;
  end_hour: number;
  title: string;
  visibility: BookingVisibility;
  attendee_count: number;
  status: BookingStatus;
  approver_role_id: string | null;
  decision_note: string;
  updated_at_utc: string;
}

export type AppRoute = "/login" | "/rooms" | "/my-bookings" | "/team-schedule" | "/approvals";
