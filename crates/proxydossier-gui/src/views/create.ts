// 19 Create a new vault and 20 Recovery key (shown once). The vault is made by the app's core and
// added to the list but not opened. The recovery key is shown a single time, saved as a text file
// in a folder the person can change, and confirmed by typing its last four characters back.

import { report, state } from "../app";
import { clean, h } from "../lib/dom";
import { AppError, create, type CreatedView } from "../lib/ipc";
import { actions, busy, button, dialogTitle, secretField, showDialog, textField, toast } from "../lib/ui";

/** An error message as a sentence: first letter capital, ends with a full stop. */
function sentence(message: string): string {
  const t = message.trim();
  if (t === "") return "Something went wrong.";
  const s = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

/** Open the Create a new vault dialog. `onCreated` runs after the person is done with the key. */
export async function startCreate(onCreated: (label: string) => void): Promise<void> {
  let defaults;
  try {
    defaults = await create.defaults();
  } catch (e) {
    report(e);
    return;
  }
  const taken = new Set(state.vaults.entries.map((e) => e.label.toLowerCase()));
  const name = textField("Name", "create-name", taken.has("work") ? "" : "Work");
  const pass = secretField("Passphrase", "create-pass");
  const again = secretField("Repeat passphrase", "create-again");
  const location = h("span", { class: "min-w-0 flex-1 truncate pl-md", title: defaults.location }, defaults.location);
  const folder = h("span", { class: "break-anywhere" }, defaults.recovery_folder);
  const recovery = h("input", { type: "checkbox", id: "create-recovery", checked: true, class: "size-4 accent-[var(--pl-accent)]" });
  const problem = h("div", { class: "pl-note pl-note--warn pl-small", role: "alert", hidden: true });
  const make = button("primary", "Create vault", () => void doCreate());

  async function pickFolder(which: "vault" | "recovery"): Promise<void> {
    try {
      const picked = await create.chooseFolder(which);
      if (!picked) return;
      if (which === "vault") {
        location.textContent = picked;
        location.title = picked;
      } else {
        folder.textContent = picked;
      }
    } catch (e) {
      report(e);
    }
  }

  const close = showDialog(
    [
      dialogTitle("create-title", "Create a new vault"),
      h("p", { class: "pl-muted" }, "A vault is one encrypted file on this PC. Only its passphrase or its recovery key can open it."),
      name.wrap,
      h("p", { class: "pl-small pl-muted -mt-2" }, "Shown in the vault list. Letters, digits, spaces, dots, dashes or underscores."),
      h("div", null,
        h("div", { class: "pl-label" }, "Location"),
        h("div", { class: "pl-input flex items-center gap-3" }, location,
          button("quiet", "Change…", () => void pickFolder("vault"))),
        h("p", { class: "pl-small pl-muted mt-1.5" }, "Not a cloud-synced, network or WSL folder.")),
      pass.wrap,
      h("p", { class: "pl-small pl-muted -mt-2" }, "At least 4 characters. Longer is safer: anyone with the vault files can keep guessing."),
      again.wrap,
      h("div", { class: "pl-panel flex flex-col gap-1.5 p-4" },
        h("label", { class: "flex items-center gap-2.5 font-semibold", for: "create-recovery" }, recovery, "Create a recovery key (recommended)"),
        h("div", { class: "pl-small pl-muted flex items-center gap-2 pl-8" },
          h("span", { class: "min-w-0 flex-1" }, "Opens the vault if you forget the passphrase. Saved as a text file in: ", folder),
          button("quiet", "Change…", () => void pickFolder("recovery")))),
      h("div", { class: "pl-dialog-actions flex flex-col gap-3" }, problem,
        h("div", { class: "flex items-center justify-end gap-3" }, button("secondary", "Cancel", () => cancel()), make)),
    ],
    { labelledBy: "create-title", width: 520, onClose: () => void create.finish() },
  );
  name.input.select();
  for (const f of [name.input, pass.input, again.input]) {
    f.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") void doCreate();
    });
  }

  function cancel(): void {
    close();
    void create.finish();
  }

  async function doCreate(): Promise<void> {
    problem.hidden = true;
    const label = name.input.value.trim();
    let made: CreatedView;
    try {
      made = await busy(make, "Setting up encryption…", () =>
        create.vault(label, pass.input.value, again.input.value, recovery.checked));
    } catch (e) {
      problem.textContent = e instanceof AppError ? sentence(e.message) : "The vault could not be created.";
      problem.hidden = false;
      return;
    }
    pass.take();
    again.take();
    close();
    if (made.key) showKey(made, onCreated);
    else {
      void create.finish();
      onCreated(made.label);
      toast(`${made.label} was created. Open it with its passphrase.`);
    }
  }
}

function showKey(made: CreatedView, onCreated: (label: string) => void): void {
  const key = made.key ?? "";
  const keyBox = h("div", { class: "pl-panel select-all break-anywhere p-4 text-center font-mono text-lg font-semibold tracking-wide" }, clean(key, 120));
  const typed = h("input", {
    id: "key-last4",
    class: "pl-input",
    type: "text",
    autocomplete: "off",
    spellcheck: "false",
    maxlength: "8",
    "aria-describedby": "key-last4-error",
  });
  const error = h("div", { class: "pl-field-error", id: "key-last4-error", role: "alert", hidden: true });
  const done = button("primary", "Done", () => finish());
  done.disabled = true;
  const confirm = button("secondary", "Confirm", () => void doConfirm());

  const saved = made.saved_file
    ? h("p", { class: "pl-small pl-muted break-anywhere" }, `Saved as ${clean(made.saved_file, 100)} in ${clean(made.saved_folder ?? "", 160)}`)
    : made.save_failed
      ? h("div", { class: "pl-note pl-note--warn pl-small" }, "The recovery file could not be saved. Write the key down now: this is the only time it is shown.")
      : null;

  const close = showDialog(
    [
      dialogTitle("key-title", "Your recovery key"),
      h("p", { class: "pl-muted" }, `If you forget the passphrase for ${clean(made.label, 40)}, this key opens it. It is shown once. ProxyDossier cannot recover the vault without the passphrase or this key.`),
      keyBox,
      saved,
      made.synced_folder_warning
        ? h("div", { class: "pl-note pl-note--warn pl-small" }, "That folder looks cloud-synced. Anyone with access to that account can read the key. Move the file somewhere private soon.")
        : null,
      h("div", null,
        h("label", { class: "pl-label", for: "key-last4" }, "To confirm you have it, type the last 4 characters"),
        h("div", { class: "flex gap-3" }, typed, confirm),
        error),
      actions(done),
    ],
    { labelledBy: "key-title", width: 560, locked: true },
  );
  typed.focus();
  typed.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") void doConfirm();
  });

  async function doConfirm(): Promise<void> {
    error.hidden = true;
    try {
      await create.confirmKey(typed.value);
    } catch (e) {
      error.textContent = e instanceof AppError ? sentence(e.message) : "Could not check that.";
      error.hidden = false;
      return;
    }
    keyBox.className = "pl-panel p-4 text-center pl-md";
    keyBox.textContent = "The key is no longer shown. Keep the saved file or your written copy safe.";
    typed.disabled = true;
    confirm.disabled = true;
    done.disabled = false;
    done.focus();
  }

  function finish(): void {
    close();
    void create.finish();
    onCreated(made.label);
    toast(`${made.label} was created. Open it with its passphrase.`);
  }
}
