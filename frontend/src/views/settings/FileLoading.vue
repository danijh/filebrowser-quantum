<template>
  <div class="card-title">
    <h2>{{ $t("fileLoading.title") }}</h2>
  </div>
  <div class="card-content">
    <div class="settings-items">
      <div class="settings-number-input item">
        <div class="no-padding">
          <label for="maxConcurrentUpload">{{ $t("fileLoading.maxConcurrentUpload") }}</label>
          <HelpTooltipIcon :text="$t('fileLoading.maxConcurrentUploadHelp')" />
        </div>
        <div>
          <input v-model.number="localuser.fileLoading.maxConcurrentUpload" type="range" min="1" max="10"
            :placeholder="$t('general.number')" />
          <span class="range-value">{{ localuser.fileLoading.maxConcurrentUpload }}</span>
        </div>
      </div>
      <div class="settings-number-input item">
        <div class="no-padding">
          <label for="uploadChunkSizeMb">{{ $t("fileLoading.uploadChunkSizeMb") }}</label>
          <HelpTooltipIcon :text="$t('fileLoading.uploadChunkSizeMbHelp')" />
        </div>
        <div class="no-padding">
          <input class="sizeInput input" v-model.number="localuser.fileLoading.uploadChunkSizeMb" type="number" min="0"
            :placeholder="$t('general.number')" />
        </div>
      </div>
      <div class="settings-number-input item">
        <div class="no-padding">
          <label for="downloadChunkSizeMb">{{ $t("fileLoading.downloadChunkSizeMb") }}</label>
          <HelpTooltipIcon :text="$t('fileLoading.downloadChunkSizeMbHelp')" />
        </div>
        <div class="no-padding">
          <input class="sizeInput input" v-model.number="localuser.fileLoading.downloadChunkSizeMb" type="number" min="0"
            :placeholder="$t('general.number')" />
        </div>
      </div>
      <div class="settings-number-input item">
        <div class="no-padding">
          <label for="uploadStallTimeoutSeconds">{{ $t("fileLoading.uploadStallTimeoutSeconds") }}</label>
          <HelpTooltipIcon :text="$t('fileLoading.uploadStallTimeoutSecondsHelp')" />
        </div>
        <div class="no-padding">
          <input class="sizeInput input" v-model.number="localuser.fileLoading.uploadStallTimeoutSeconds" type="number" min="1"
            :placeholder="$t('general.number')" />
        </div>
      </div>
      <ToggleSwitch class="item" v-model="localuser.fileLoading.clearAll" @change="updateSettings"
        :name="$t('fileLoading.clearAll')"
        :description="$t('fileLoading.clearAllDescription')" />
      <ToggleSwitch class="item" v-model="localuser.fileLoading.encryptUploads" @change="updateSettings"
        :disabled="encryptUploadsEnforced"
        :name="$t('encryption.encryptUploads')"
        :description="$t('encryption.encryptUploadsDescription')" />
    </div>
    <div class="card-actions">
      <button
        type="button"
        class="button button--flat"
        @click="updateSettings"
      >
        {{ $t("general.save") }}
      </button>
    </div>
  </div>
  <div class="card-title">
    <h2>{{ $t("encryption.masterKeyTitle") }}</h2>
  </div>
  <div class="card-content">
    <div class="settings-items">
      <div class="item encryption-key-actions">
        <p class="encryption-key-hint">{{ $t("encryption.masterKeyExportHint") }}</p>
        <div class="preview-buttons">
          <button
            type="button"
            class="button button--flat"
            :disabled="!hasMasterKey"
            @click="exportMasterKey"
          >
            {{ $t("encryption.exportKey") }}
          </button>
          <button
            type="button"
            class="button button--flat"
            @click="$refs.keyFileInput.click()"
          >
            {{ $t("encryption.importKey") }}
          </button>
        </div>
        <input
          ref="keyFileInput"
          type="file"
          accept=".json,application/json"
          class="hidden"
          @change="importMasterKey"
        />
      </div>
      <div class="item encryption-key-actions">
        <p class="encryption-key-hint">{{ $t("encryption.recoveryStatusHint") }}</p>
        <p class="encryption-key-hint">
          {{ hasRecoveryCode ? $t("encryption.recoveryEnabled") : $t("encryption.recoveryDisabled") }}
        </p>
        <div class="preview-buttons">
          <button
            type="button"
            class="button button--flat"
            :disabled="!hasMasterKey"
            @click="setupRecoveryCode"
          >
            {{ hasRecoveryCode ? $t("encryption.recoveryRegenerate") : $t("encryption.recoverySetup") }}
          </button>
          <button
            v-if="hasRecoveryCode"
            type="button"
            class="button button--flat"
            @click="removeRecoveryCode"
          >
            {{ $t("encryption.recoveryRemove") }}
          </button>
        </div>
      </div>
      <div v-if="passkeyCapable" class="item encryption-key-actions">
        <p class="encryption-key-hint">{{ $t("encryption.passkeySupported") }}</p>
        <p class="encryption-key-hint">
          {{ $t("encryption.passkeysStatus", { count: passkeyCount }) }}
        </p>
        <div class="preview-buttons">
          <button
            type="button"
            class="button button--flat"
            :disabled="!hasMasterKey"
            @click="registerPasskey"
          >
            {{ $t("encryption.passkeyRegister") }}
          </button>
          <button
            v-if="passkeyCount > 0"
            type="button"
            class="button button--flat"
            @click="removePasskeys"
          >
            {{ $t("encryption.passkeyRemove") }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>

<script>
import { notify } from "@/notify";
import HelpTooltipIcon from "@/components/HelpTooltipIcon.vue";
import { state, mutations, getters } from "@/store";
import ToggleSwitch from "@/components/settings/ToggleSwitch.vue";
import {
  ensureMasterKey,
  loadMasterEnvelope,
  masterKeyFileName,
  offerRecoverySetup,
  parseMasterKeyFile,
  registerPasskeyForScope,
  removePasskeyForScope,
  saveMasterEnvelope,
  serializeMasterKeyFile,
} from "@/utils/crypto/masterKey";
import {
  deleteRecoveryBlob,
  getRecoveryBlob,
} from "@/api/encryption.js";
import {
  passkeySupported,
  platformAuthenticatorAvailable,
} from "@/utils/crypto/passkey.js";

export default {
  name: "fileLoading",
  components: {
    HelpTooltipIcon,
    ToggleSwitch,
  },

  data() {
    return {
      localuser: { fileLoading: { clearAll: false } },
      hasMasterKey: false,
      hasRecoveryCode: false,
      passkeyCapable: false,
      passkeyCount: 0,
    };
  },
  computed: {
    user() {
      return state.user;
    },
    active() {
      return state.activeSettingsView === "fileLoading-main";
    },
    encryptUploadsEnforced() {
      return (
        !getters.isAdmin() &&
        !!state.enforcedUserDefaults?.fileLoading?.encryptUploads
      );
    },
  },
  mounted() {
    this.localuser = JSON.parse(JSON.stringify(state.user));
    this.refreshMasterKeyState();
    this.refreshRecoveryState();
    this.refreshPasskeyState();
    void mutations.syncEnforcedUserDefaults();
    if (!this.localuser.fileLoading) {
      this.localuser.fileLoading = {};
    }
    if (this.localuser.fileLoading.downloadChunkSizeMb === undefined || this.localuser.fileLoading.downloadChunkSizeMb === null) {
      this.localuser.fileLoading.downloadChunkSizeMb = 0;
    }
    if (!(this.localuser.fileLoading.uploadStallTimeoutSeconds > 0)) {
      this.localuser.fileLoading.uploadStallTimeoutSeconds = 10;
    }
  },
  methods: {
    async updateSettings(event) {
      if (event !== undefined) {
        event.preventDefault();
      }
      try {
        await mutations.updateCurrentUser(this.localuser);
        notify.showSuccessToast(this.$t("settings.settingsUpdated"));
      } catch (e) {
        console.error(e);
      }
    },
    masterKeyScope() {
      return `user:${state.user?.username || "default"}`;
    },
    async refreshMasterKeyState() {
      this.hasMasterKey = !!(await loadMasterEnvelope(this.masterKeyScope()));
    },
    async exportMasterKey() {
      const scope = this.masterKeyScope();
      const envelope = await loadMasterEnvelope(scope);
      if (!envelope) {
        notify.showErrorToast(this.$t("encryption.noMasterKey"));
        return;
      }
      const blob = new Blob([serializeMasterKeyFile(scope, envelope)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = masterKeyFileName(scope);
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify.showSuccessToast(this.$t("encryption.keyExported"));
    },
    async importMasterKey(event) {
      const file = event.target.files && event.target.files[0];
      event.target.value = "";
      if (!file) return;
      try {
        const { envelope } = parseMasterKeyFile(await file.text());
        const scope = this.masterKeyScope();
        const saved = await saveMasterEnvelope(scope, envelope);
        if (!saved) {
          notify.showErrorToast(this.$t("encryption.keyImportFailed"));
          return;
        }
        // The imported envelope joins the keyring alongside existing keys —
        // do NOT clear unlocked/persisted keys; files under the imported
        // secret unlock lazily via resolveMasterFileKey.
        await this.refreshMasterKeyState();
        notify.showSuccessToast(this.$t("encryption.keyImported"));
      } catch (e) {
        notify.showErrorToast(
          e instanceof Error && e.message
            ? e.message
            : this.$t("encryption.invalidKeyFile"),
        );
      }
    },
    async refreshRecoveryState() {
      try {
        this.hasRecoveryCode = !!(await getRecoveryBlob());
      } catch {
        this.hasRecoveryCode = false;
      }
    },
    async setupRecoveryCode() {
      const scope = this.masterKeyScope();
      try {
        // Unlocks (or creates) the master key — may prompt for passphrase.
        const kek = await ensureMasterKey(scope);
        const ok = await offerRecoverySetup(scope, kek);
        if (ok) {
          notify.showSuccessToast(this.$t("encryption.recoverySetupDone"));
        }
        await this.refreshRecoveryState();
      } catch (e) {
        notify.showErrorToast(
          e instanceof Error && e.message ? e.message : String(e),
        );
      }
    },
    async removeRecoveryCode() {
      try {
        await deleteRecoveryBlob();
        notify.showSuccessToast(this.$t("encryption.recoveryRemoved"));
      } catch (e) {
        notify.showErrorToast(
          e instanceof Error && e.message ? e.message : String(e),
        );
      }
      await this.refreshRecoveryState();
    },
    async refreshPasskeyState() {
      try {
        this.passkeyCapable =
          passkeySupported() && (await platformAuthenticatorAvailable());
        this.passkeyCount = 0;
        if (this.passkeyCapable) {
          const { listPasskeyEntries } = await import("@/utils/crypto/passkey.js");
          this.passkeyCount = Object.keys(await listPasskeyEntries()).length;
        }
      } catch {
        this.passkeyCapable = false;
        this.passkeyCount = 0;
      }
    },
    async registerPasskey() {
      const scope = this.masterKeyScope();
      try {
        // Unlocks (or creates) the master key — may prompt for passphrase.
        const kek = await ensureMasterKey(scope);
        await registerPasskeyForScope(kek, state.user?.username || "user");
        notify.showSuccessToast(this.$t("encryption.passkeyRegistered"));
      } catch (e) {
        notify.showErrorToast(
          e instanceof Error && e.message
            ? e.message
            : this.$t("encryption.passkeyFailed"),
        );
      }
      await this.refreshPasskeyState();
    },
    async removePasskeys() {
      try {
        await removePasskeyForScope();
        notify.showSuccessToast(this.$t("encryption.passkeyRemoved"));
      } catch (e) {
        notify.showErrorToast(
          e instanceof Error && e.message ? e.message : String(e),
        );
      }
      await this.refreshPasskeyState();
    },
  },
};
</script>

<style scoped>
.card-content h3 {
  text-align: center;
}

.settings-number-input {
  display: flex;
  align-items: center;
  justify-content: space-between;
  width: 100%;
  padding: 1em;
}

.settings-number-input div {
  display: flex;
  padding: 0.5em;
  align-items: center;
}

.range-value {
  margin-left: 1em;
  min-width: 2ch;
  text-align: center;
}

.item {
  padding: 1em;
}

.card-actions {
  margin-top: 1em;
}

.encryption-key-actions {
  display: flex;
  flex-direction: column;
  gap: 0.75em;
}

.encryption-key-hint {
  margin: 0;
  opacity: 0.7;
}

.preview-buttons {
  display: flex;
  gap: 0.5em;
}

.hidden {
  display: none;
}
</style>
