<script setup lang="ts">
import type { RoomBooking } from "../types";

defineProps<{
  teamId: string;
  bookings: RoomBooking[];
}>();

function padHour(h: number): string {
  return `${String(h).padStart(2, "0")}:00`;
}
</script>

<template>
  <section data-testid="page-team-schedule">
    <h2>Team Schedule ({{ teamId }})</h2>
    <ul data-testid="team-schedule-list" style="list-style: none; padding: 0; display: grid; gap: 10px">
      <li
        v-for="b in bookings"
        :key="b.booking_id"
        :data-testid="`team-booking-row-${b.booking_id}`"
        style="border: 1px solid #d0d7de; border-radius: 8px; padding: 12px"
      >
        <div style="display: flex; justify-content: space-between; align-items: center">
          <strong>{{ b.title }}</strong>
          <span :data-booking-status="b.status">
            <span data-testid="booking-status-value">{{ b.status }}</span>
          </span>
        </div>
        <small>
          Requester: {{ b.requester_role_id }} · {{ b.room_name }} · {{ b.booking_date }} {{ padHour(b.start_hour) }}-{{
            padHour(b.end_hour)
          }}
        </small>
      </li>
    </ul>
  </section>
</template>
