<template>
  <div class="card-content">
    <p class="mk-hint">{{ $t("encryption.recoverySetupHint") }}</p>
    <div class="recovery-words">
      <span v-for="(word, i) in wordList" :key="i" class="recovery-word">
        <span class="recovery-index">{{ i + 1 }}</span>{{ word }}
      </span>
    </div>
    <p class="mk-warning">{{ $t("encryption.recoverySetupWarning") }}</p>
  </div>

  <div class="card-actions">
    <button
      class="button button--flat"
      type="button"
      @click="skip"
    >
      {{ $t("encryption.recoverySetupSkip") }}
    </button>
    <button
      class="button"
      type="button"
      @click="confirm"
    >
      {{ $t("encryption.recoverySetupConfirm") }}
    </button>
  </div>
</template>

<script>
import { mutations } from "@/store";

export default {
  name: "RecoveryPhraseSetup",
  props: {
    promptId: { type: [String, Number], default: null },
    submitCallback: { type: Function, required: true },
    words: { type: String, default: "" },
  },
  computed: {
    wordList() {
      return (this.words || "").split(" ").filter(Boolean);
    },
  },
  methods: {
    finish(result) {
      mutations.closeTopPrompt(undefined, { skipCancel: true });
      this.submitCallback(result);
    },
    confirm() {
      this.finish({ words: this.words });
    },
    skip() {
      this.finish({ skip: true });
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
  margin-top: 1em;
  color: var(--warningColor, #b8860b);
  font-size: 0.9em;
}
.recovery-words {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 0.5em;
  padding: 1em;
  background: var(--backgroundSecondary, rgba(127, 127, 127, 0.08));
  border-radius: 8px;
  user-select: all;
}
.recovery-word {
  display: flex;
  gap: 0.5em;
  font-family: monospace;
  font-size: 0.95em;
}
.recovery-index {
  color: var(--textSecondary, #888);
  min-width: 1.5em;
}
</style>
