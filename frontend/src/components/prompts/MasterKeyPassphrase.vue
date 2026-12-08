<template>
  <div class="card-content">
    <p v-if="hintKey" class="mk-hint">{{ $t(hintKey) }}</p>
    <div v-if="localError" class="form-invalid">{{ localError }}</div>
    <div class="form-flex-group">
      <input
        class="input"
        v-focus
        type="password"
        autocomplete="off"
        :placeholder="$t('encryption.passphrase')"
        v-model="passphrase"
        @keyup.enter="canSubmit && submit()"
      />
      <input
        v-if="isNew"
        class="input"
        type="password"
        autocomplete="off"
        :placeholder="$t('encryption.passphraseConfirm')"
        v-model="passphraseConfirm"
        @keyup.enter="canSubmit && submit()"
      />
    </div>
  </div>

  <div class="card-actions">
    <button
      class="button button--flat"
      type="button"
      @click="submit"
      :disabled="!canSubmit"
    >
      {{ $t("general.confirm") }}
    </button>
  </div>
</template>

<script>
import { mutations } from "@/store";

export default {
  name: "MasterKeyPassphrase",
  props: {
    promptId: { type: [String, Number], default: null },
    submitCallback: { type: Function, required: true },
    isNew: { type: Boolean, default: false },
    wrongAttempt: { type: Boolean, default: false },
    kind: { type: String, default: "" },
  },
  data() {
    return {
      passphrase: "",
      passphraseConfirm: "",
      localError: this.wrongAttempt ? this.$t("encryption.wrongPassphrase") : "",
    };
  },
  computed: {
    hintKey() {
      if (this.kind === "share") return "encryption.shareKeyUnlockHint";
      return this.isNew
        ? "encryption.masterKeyNewHint"
        : "encryption.masterKeyUnlockHint";
    },
    canSubmit() {
      if (this.passphrase.length < 8) return false;
      if (this.isNew && this.passphrase !== this.passphraseConfirm) return false;
      return true;
    },
  },
  methods: {
    submit() {
      if (!this.canSubmit) {
        if (this.isNew && this.passphrase !== this.passphraseConfirm) {
          this.localError = this.$t("encryption.passphraseMismatch");
        } else if (this.passphrase.length < 8) {
          this.localError = this.$t("encryption.passphraseTooShort");
        }
        return;
      }
      mutations.closeTopPrompt(undefined, { skipCancel: true });
      this.submitCallback({ passphrase: this.passphrase });
    },
  },
};
</script>

<style scoped>
.mk-hint {
  margin-bottom: 1em;
  color: var(--textSecondary, inherit);
}
</style>
