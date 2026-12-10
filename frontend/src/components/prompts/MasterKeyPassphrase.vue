<template>
  <div class="card-content">
    <p v-if="hintKey" class="mk-hint">{{ $t(hintKey) }}</p>
    <p v-if="isNew && !useRecovery" class="mk-warning">{{ $t("encryption.masterKeyNewWarning") }}</p>
    <div v-if="localError" class="form-invalid">{{ localError }}</div>
    <div v-if="useRecovery" class="form-flex-group">
      <textarea
        class="input"
        v-focus
        rows="4"
        autocomplete="off"
        :placeholder="$t('encryption.recoveryCodePlaceholder')"
        v-model="recoveryWords"
      ></textarea>
    </div>
    <div v-else class="form-flex-group">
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
    <button
      v-if="hasPasskeys"
      class="button mk-passkey-btn"
      type="button"
      @click="usePasskey"
    >
      {{ $t("encryption.usePasskey") }}
    </button>
    <button
      v-if="!useRecovery"
      class="button button--flat mk-recovery-link"
      type="button"
      @click="mode = 'recovery'"
    >
      {{ $t("encryption.useRecoveryCode") }}
    </button>
    <button
      v-if="useRecovery"
      class="button button--flat mk-recovery-link"
      type="button"
      @click="mode = 'passphrase'; recoveryWords = ''"
    >
      {{ $t("encryption.usePassphraseInstead") }}
    </button>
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
    hasPasskeys: { type: Boolean, default: false },
  },
  data() {
    return {
      passphrase: "",
      passphraseConfirm: "",
      mode: "passphrase",
      recoveryWords: "",
      localError: this.wrongAttempt ? this.$t("encryption.wrongPassphrase") : "",
    };
  },
  computed: {
    useRecovery() {
      return this.mode === "recovery";
    },
    hintKey() {
      if (this.useRecovery) return "encryption.recoveryCodeHint";
      if (this.kind === "share") return "encryption.shareKeyUnlockHint";
      return this.isNew
        ? "encryption.masterKeyNewHint"
        : "encryption.masterKeyUnlockHint";
    },
    canSubmit() {
      if (this.useRecovery) {
        return this.recoveryWords.trim().split(/\s+/).length >= 12;
      }
      if (this.passphrase.length < 8) return false;
      if (this.isNew && this.passphrase !== this.passphraseConfirm) return false;
      return true;
    },
  },
  methods: {
    usePasskey() {
      mutations.closeTopPrompt(undefined, { skipCancel: true });
      this.submitCallback({ usePasskey: true });
    },
    submit() {
      if (this.useRecovery) {
        if (!this.canSubmit) return;
        mutations.closeTopPrompt(undefined, { skipCancel: true });
        this.submitCallback({ recoveryWords: this.recoveryWords });
        return;
      }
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
.mk-warning {
  margin-bottom: 1em;
  color: var(--warningColor, #b8860b);
  font-size: 0.9em;
}
.mk-passkey-btn {
  width: 100%;
  margin-bottom: 0.75em;
}
.mk-recovery-link {
  margin-top: 0.75em;
  padding-left: 0;
}
textarea.input {
  width: 100%;
  font-family: monospace;
  resize: vertical;
}
</style>
