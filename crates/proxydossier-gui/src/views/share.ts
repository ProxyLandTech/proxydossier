// Share a copy of the open vault and 18 Transfer passphrase with the copy button.
// The copy holds only what is live now (no history, no hidden records). The transfer passphrase
// is generated, shown once, and copied by the app (cleared from the clipboard after 30 seconds).

import { report, state } from "../app";
import { clean, h, plural } from "../lib/dom";
import { icon } from "../lib/icons";
import { AppError, share, type ShareView, type SharedView } from "../lib/ipc";
import { actions, busy, button, dialogTitle, showDialog, toast } from "../lib/ui";

export async function startShare(person?:string): Promise<void> {
  let view: ShareView | null;
  try {
    view = await share.chooseFile(person);
  } catch (e) {
    report(e);
    return;
  }
  if (!view) return;
  const v = view;
  const create = button("primary", "Create the file", () => void doCreate());
  const close = showDialog(
    [
      dialogTitle("share-title", person?"Share an encrypted person selection":`Share a copy of ${clean(state.open?.label ?? v.vault_name, 40)}`),
      h("p", { class: "pl-muted" }, "The person gets their own separate vault: a new key, a new ID and their own passphrase. Nothing in your vault changes."),
      h("div", { class: "pl-panel flex flex-col gap-2 p-4 pl-md" },
        h("div", null, h("span", { class: "pl-muted" }, "The copy holds: "), h("span", { class: "font-semibold" },
          `${plural(v.people, "person", "people")}, ${plural(v.notes, "note", "notes")}, ${plural(v.sources, "source", "sources")}, ${plural(v.attachments, "file", "files")}`)),
        h("div", null, h("span", { class: "pl-muted" }, "Left out: "),
          `${plural(v.hidden_left_out, "hidden record", "hidden records")}, ${plural(v.deleted_notes_left_out, "deleted note", "deleted notes")}, and all change history.`),
        v.unselected_left_out?h("div",{class:"pl-small pl-muted"},`${plural(v.unselected_left_out,"unselected live entity","unselected live entities")} and relationships to them omitted.`):null,
        v.person_fields_left_out || v.reset_scopes ? h("div", { class: "pl-small pl-muted" }, `${plural(v.person_fields_left_out, "person link", "person links")} left out; ${plural(v.reset_scopes, "field scope", "field scopes")} reset to all people.`) : null,
        h("div", { class: "break-anywhere" }, h("span", { class: "pl-muted" }, "File: "), v.path)),
      v.synced_folder_warning
        ? h("div", { class: "pl-note pl-note--warn pl-small" }, "That folder looks cloud-synced. The file is encrypted, but keep the passphrase out of that account.")
        : null,
      actions(button("secondary", "Cancel", () => { close(); void share.finish(); }), create),
    ],
    { labelledBy: "share-title", width: 560, onClose: () => void share.finish() },
  );

  async function doCreate(): Promise<void> {
    try {
      const shared = await busy(create, "Locking the file… (a few seconds)", () => share.create());
      close();
      showPhrase(shared);
    } catch (e) {
      close();
      void share.finish();
      toast(e instanceof AppError ? e.message : "The copy could not be created.");
    }
  }
}

/** 18: the transfer passphrase, shown once, with the copy button. */
function showPhrase(s: SharedView): void {
  const status = h("div", { class: "flex min-w-0 flex-1 items-center gap-1.5 pl-small font-medium", role: "status" });
  const copyBtn = button("secondary", [icon("copy", 16), "Copy passphrase"], () => void doCopy());
  const words = h(
    "div",
    { class: "pl-panel grid grid-cols-3 gap-2.5 p-4", "aria-label": "Transfer passphrase" },
    s.words.map((w, i) =>
      h("div", { class: "word-chip flex items-baseline gap-2" },
        h("span", { class: "pl-xs pl-muted font-medium" }, String(i + 1)),
        h("span", { class: "pl-heading", style: undefined }, clean(w, 40)))),
  );
  const done = button("primary", "Done", () => finish());
  const close = showDialog(
    [
      dialogTitle("phrase-title", "Your transfer passphrase"),
      h("p", { class: "pl-muted" }, `The person who receives ${clean(s.file_name, 80)} needs this to open it. It is shown once and is not saved anywhere.`),
      words,
      h("div", { class: "flex items-center gap-3" }, copyBtn, status),
      h("div", { class: "pl-note pl-note--tint flex flex-col gap-1" },
        h("span", { class: "font-semibold pl-md" }, "Send the passphrase a different way than the file."),
        h("span", { class: "pl-md" }, "For example: the file on a USB stick, the passphrase by phone call.")),
      s.synced_folder_warning
        ? h("div", { class: "pl-note pl-note--warn pl-small" }, "That folder looks cloud-synced. Keep the passphrase out of that account.")
        : null,
      h("p", { class: "pl-small pl-muted break-anywhere" }, `Saved: ${s.path}`),
      actions(done),
    ],
    { labelledBy: "phrase-title", width: 560, locked: true },
  );
  done.focus();

  function finish(): void {
    close();
    void share.finish();
    toast("The copy is saved. The passphrase is no longer kept by the app.");
  }

  async function doCopy(): Promise<void> {
    try {
      const r = await share.copyPhrase();
      status.replaceChildren(
        h("span", { style: undefined, class: "text-[var(--pl-ok-ink)]" }, icon("check", 16, 2.5)),
        h("span", { class: "text-[var(--pl-ok-ink)]" }, `Copied. The clipboard is cleared in ${r.clear_after_seconds} seconds if it still holds the passphrase.`),
      );
    } catch (e) {
      status.replaceChildren(h("span", { class: "text-[var(--pl-danger-ink)]" }, e instanceof AppError ? `${e.message}. Write the words down instead.` : "Not copied. Write the words down instead."));
    }
  }
}
