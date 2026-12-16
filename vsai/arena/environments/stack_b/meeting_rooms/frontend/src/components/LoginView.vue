<script setup lang="ts">
import { ref } from "vue";

const emit = defineEmits<{
  (e: "submit-login", payload: { roleId: string; passcode: string }): void;
}>();

const roleId = ref("");
const passcode = ref("");

function onSubmit() {
  emit("submit-login", { roleId: roleId.value.trim(), passcode: passcode.value });
  passcode.value = "";
}
</script>

<template>
  <section
    data-testid="page-login"
    style="max-width: 420px; border: 1px solid #d0d7de; border-radius: 8px; padding: 20px"
  >
    <h2>Synthetic User Sign-In (Vue)</h2>
    <form style="display: flex; flex-direction: column; gap: 12px" @submit.prevent="onSubmit">
      <label>
        Role ID
        <input
          v-model="roleId"
          data-testid="input-role-id"
          type="text"
          placeholder="syn_alice"
          required
          style="display: block; width: 100%; padding: 8px; margin-top: 4px"
        />
      </label>
      <label>
        Synthetic Passcode
        <input
          v-model="passcode"
          data-testid="input-passcode"
          type="password"
          required
          style="display: block; width: 100%; padding: 8px; margin-top: 4px"
        />
      </label>
      <button type="submit" data-testid="btn-login" style="padding: 8px 14px">
        Sign In
      </button>
    </form>
  </section>
</template>
