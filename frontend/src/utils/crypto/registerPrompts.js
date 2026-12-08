// Wires the FBQENC master-key passphrase prompt into the app's prompt system.
// Import once at startup (main.ts).

import { mutations } from "@/store/index.ts";
import { setPassphrasePrompter } from "./masterKey.js";

setPassphrasePrompter(({ isNew, attempt, kind }) => {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    mutations.showPrompt({
      name: "MasterKeyPassphrase",
      cancel: () => finish(null),
      props: {
        isNew,
        wrongAttempt: attempt > 0,
        kind: kind || "",
        submitCallback: async (result) => finish(result),
      },
    });
  });
});
