<script setup lang="ts">
import type { RoomBooking } from "../types";

defineProps<{
  pendingBookings: RoomBooking[];
}>();

const emit = defineEmits<{
  (e: "decide", payload: { bookingId: number; decision: "approved" | "rejected" }): void;
}>();

function padHour(h: number): string {
  return `${String(h).padStart(2, "0")}:00`;
}
</script>

<template>
  <section data-testid="page-approvals">
    <h2>Pending Booking Approvals</h2>
    <p v-if="pendingBookings.length === 0" data-testid="approvals-empty">
      No pending bookings awaiting decision.
    </p>
    <ul v-else data-testid="approvals-list" style="list-style: none; padding: 0; display: grid; gap: 10px">
      <li
        v-for="b in pendingBookings"
        :key="b.booking_id"
        :data-testid="`approval-row-${b.booking_id}`"
        style="border: 1px solid #d0d7de; border-radius: 8px; padding: 12px"
      >
        <div style="display: flex; justify-content: space-between; align-items: center">
          <strong>{{ b.title }}</strong>
          <span data-testid="booking-status-value">{{ b.status }}</span>
        </div>
        <p style="margin: 6px 0">
          Requester: {{ b.requester_role_id }} ({{ b.team_id }}) · {{ b.room_name }} · {{ b.booking_date }}
          {{ padHour(b.start_hour) }}-{{ padHour(b.end_hour) }}
        </p>
        <div style="display: flex; gap: 8px">
          <button
            type="button"
            :data-testid="`btn-approve-${b.booking_id}`"
            @click="emit('decide', { bookingId: b.booking_id, decision: 'approved' })"
          >
            Approve
          </button>
          <button
            type="button"
            :data-testid="`btn-reject-${b.booking_id}`"
            @click="emit('decide', { bookingId: b.booking_id, decision: 'rejected' })"
          >
            Reject
          </button>
        </div>
      </li>
    </ul>
  </section>
</template>
