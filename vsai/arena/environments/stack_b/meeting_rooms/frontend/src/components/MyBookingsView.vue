<script setup lang="ts">
import type { RoomBooking } from "../types";

defineProps<{
  bookings: RoomBooking[];
}>();

const emit = defineEmits<{
  (e: "cancel-booking", bookingId: number): void;
}>();

function padHour(h: number): string {
  return `${String(h).padStart(2, "0")}:00`;
}
</script>

<template>
  <section data-testid="page-my-bookings">
    <h2>Personal Booking Schedule</h2>
    <ul data-testid="my-bookings-list" style="list-style: none; padding: 0; display: grid; gap: 10px">
      <li
        v-for="b in bookings"
        :key="b.booking_id"
        :data-testid="`booking-row-${b.booking_id}`"
        style="border: 1px solid #d0d7de; border-radius: 8px; padding: 12px"
      >
        <div style="display: flex; justify-content: space-between; align-items: center">
          <strong>{{ b.title }}</strong>
          <span :data-testid="`booking-status-${b.booking_id}`" :data-booking-status="b.status">
            [{{ b.visibility }}] · <span data-testid="booking-status-value">{{ b.status }}</span>
          </span>
        </div>
        <p style="margin: 6px 0; color: #57606a">
          {{ b.room_name }} ({{ b.room_code }}) · {{ b.booking_date }} {{ padHour(b.start_hour) }}-{{
            padHour(b.end_hour)
          }}
          · Attendees: {{ b.attendee_count }}
        </p>
        <button
          v-if="b.status === 'pending' || b.status === 'approved'"
          type="button"
          :data-testid="`btn-cancel-booking-${b.booking_id}`"
          @click="emit('cancel-booking', b.booking_id)"
        >
          Cancel Booking
        </button>
      </li>
    </ul>
  </section>
</template>
