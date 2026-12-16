<script setup lang="ts">
import { ref } from "vue";
import type { BookingVisibility, MeetingRoom, RoomAvailability, SyntheticUser } from "../types";

defineProps<{
  user: SyntheticUser;
  rooms: MeetingRoom[];
  selectedRoomId: number;
  selectedDate: string;
  availability: RoomAvailability | null;
}>();

const emit = defineEmits<{
  (e: "select-room", roomId: number): void;
  (e: "change-date", dateStr: string): void;
  (
    e: "create-booking",
    payload: {
      title: string;
      startHour: number;
      endHour: number;
      attendeeCount: number;
      visibility: BookingVisibility;
    }
  ): void;
}>();

const bookingTitle = ref("");
const startHour = ref(14);
const endHour = ref(15);
const attendeeCount = ref(4);
const visibility = ref<BookingVisibility>("team");

const startHours = [9, 10, 11, 12, 13, 14, 15, 16, 17];
const endHours = [10, 11, 12, 13, 14, 15, 16, 17, 18];

function padHour(h: number): string {
  return `${String(h).padStart(2, "0")}:00`;
}

function onSubmitBooking() {
  emit("create-booking", {
    title: bookingTitle.value.trim(),
    startHour: startHour.value,
    endHour: endHour.value,
    attendeeCount: attendeeCount.value,
    visibility: visibility.value,
  });
  bookingTitle.value = "";
}
</script>

<template>
  <section data-testid="page-rooms">
    <h2>Meeting Rooms &amp; Availability</h2>
    <p data-testid="rooms-user-banner">
      Signed in as <strong>{{ user.display_name }}</strong> ({{ user.role_id }} / {{ user.role_kind }} /
      {{ user.team_id }})
    </p>

    <div style="display: grid; grid-template-columns: 1fr 1.4fr; gap: 16px; align-items: start">
      <div>
        <h3>Room Directory</h3>
        <ul data-testid="room-list" style="list-style: none; padding: 0; display: grid; gap: 8px">
          <li
            v-for="rm in rooms"
            :key="rm.room_id"
            :data-testid="`room-card-${rm.room_id}`"
            :style="{
              border: rm.room_id === selectedRoomId ? '2px solid #0969da' : '1px solid #d0d7de',
              borderRadius: '8px',
              padding: '10px',
            }"
          >
            <div style="display: flex; justify-content: space-between; align-items: center">
              <strong>{{ rm.name }}</strong>
              <span>{{ rm.room_code }}</span>
            </div>
            <small>
              {{ rm.floor_label }} · Capacity {{ rm.capacity }} ·
              {{ rm.requires_approval ? "Approval Required" : "Instant Confirm" }}
            </small>
            <div style="margin-top: 6px">
              <button
                type="button"
                :data-testid="`btn-select-room-${rm.room_id}`"
                @click="emit('select-room', rm.room_id)"
              >
                Inspect Availability
              </button>
            </div>
          </li>
        </ul>
      </div>

      <div style="border: 1px solid #d0d7de; border-radius: 8px; padding: 16px">
        <h3>Room Detail &amp; Hourly Availability</h3>
        <label style="display: block; margin-bottom: 10px">
          Date:
          <input
            data-testid="input-availability-date"
            type="date"
            :value="selectedDate"
            style="margin-left: 8px; padding: 4px"
            @change="emit('change-date', ($event.target as HTMLInputElement).value)"
          />
        </label>

        <div v-if="availability" data-testid="room-detail-panel">
          <p>
            <strong>{{ availability.room.name }}</strong> ({{ availability.room.room_code }}) · Equipment:
            {{ availability.room.equipment.join(", ") }}
          </p>
          <ul
            data-testid="availability-slots"
            style="list-style: none; padding: 0; display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 6px"
          >
            <li
              v-for="slot in availability.slots"
              :key="slot.start_hour"
              :data-testid="`slot-hour-${slot.start_hour}`"
              :data-slot-available="slot.available ? 'true' : 'false'"
              :style="{
                padding: '6px',
                borderRadius: '6px',
                fontSize: '0.85rem',
                background: slot.available ? '#dafbe1' : '#ffebe9',
                border: '1px solid #d0d7de',
              }"
            >
              <div>{{ slot.label }}</div>
              <small>{{ slot.available ? "free" : `occupied (${slot.blocking_status})` }}</small>
            </li>
          </ul>
        </div>

        <form
          data-testid="form-create-booking"
          style="margin-top: 16px; display: grid; gap: 8px; border-top: 1px solid #d0d7de; padding-top: 12px"
          @submit.prevent="onSubmitBooking"
        >
          <h4 style="margin: 0">Request Booking</h4>
          <input
            v-model="bookingTitle"
            data-testid="input-booking-title"
            type="text"
            placeholder="Meeting Title"
            required
            style="padding: 8px"
          />
          <div style="display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px">
            <label>
              Start
              <select
                v-model.number="startHour"
                data-testid="select-start-hour"
                style="display: block; width: 100%; padding: 6px"
              >
                <option v-for="h in startHours" :key="h" :value="h">{{ padHour(h) }}</option>
              </select>
            </label>
            <label>
              End
              <select
                v-model.number="endHour"
                data-testid="select-end-hour"
                style="display: block; width: 100%; padding: 6px"
              >
                <option v-for="h in endHours" :key="h" :value="h">{{ padHour(h) }}</option>
              </select>
            </label>
            <label>
              Attendees
              <input
                v-model.number="attendeeCount"
                data-testid="input-attendee-count"
                type="number"
                min="1"
                max="30"
                style="display: block; width: 100%; padding: 6px"
              />
            </label>
          </div>
          <select v-model="visibility" data-testid="select-visibility" style="padding: 8px">
            <option value="team">team</option>
            <option value="personal">personal</option>
          </select>
          <button type="submit" data-testid="btn-submit-booking" style="padding: 8px 14px; width: fit-content">
            Submit Booking Request
          </button>
        </form>
      </div>
    </div>
  </section>
</template>
