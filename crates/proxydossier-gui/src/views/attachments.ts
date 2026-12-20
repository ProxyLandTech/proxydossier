// Attachments are reviewed before any vault write. Only native Rust dialogs select paths.
import { report } from "../app";
import { clean, h } from "../lib/dom";
import { attachments, type AttachmentReview, type AttachmentView, type ProfileView } from "../lib/ipc";
import { actions, busy, button, dialogOpen, dialogTitle, showDialog, textField, toast } from "../lib/ui";
import { reloadAfterSave } from "./people";

function size(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${(bytes / (1024 * 1024)).toFixed(1)} MB` : `${Math.max(1, Math.ceil(bytes / 1024))} KB`;
}

export function renderAttachments(profile: ProfileView): HTMLElement {
  if (profile.deleted) return h("section", { class: "card pl-small pl-muted" }, "Restore this person to view their files.");
  const person = profile.uuid;
  const list = h("div", { class: "flex flex-col gap-2" }, h("p", { class: "pl-small pl-muted" }, "Reading files…"));
  const add = button("primary", "+ Add file", () => startAdd());
  const card = h("section", { class: "card flex flex-col gap-3" },
    h("div", { class: "flex items-center justify-between gap-2" }, h("h2", { class: "card-title" }, "Files"), add),
    h("div", { class: "attachment-drop pl-small pl-muted" }, "Drop a file into this window, or choose Add file. Files are limited to 32 MB."), list);
  let reviewing = false;
  let pollError = false;

  function review(plan: AttachmentReview): void {
    if (!card.isConnected) { void attachments.cancel(); return; }
    reviewing = true;
    const f = plan.file;
    const confirm = button("primary", plan.removing ? "Remove file" : "Add encrypted file", () => void apply());
    const close = showDialog([
      dialogTitle("attachment-review", plan.removing ? "Remove file?" : "Review file"),
      h("div", { class: "change-box flex flex-col gap-1" }, h("div", { class: "font-semibold break-anywhere" }, clean(f.title, 150)),
        h("div", { class: "pl-small pl-muted break-anywhere" }, `${clean(f.original_name, 150)} · ${size(f.size)}`)),
      h("p", { class: "pl-small pl-muted" }, plan.removing ? "Removes the encrypted attachment from this vault. Copies in backups and exports still exist." : "The original file is left in place. The vault stores an encrypted copy."),
      plan.photo_metadata ? h("p", { class: "pl-note pl-note--warn pl-small" }, `${plan.photo_location ? "This photo contains location metadata." : "This photo contains metadata that may include location."} The stored original is kept intact. Save a copy removes supported photo metadata by default.`) : null,
      actions(button("secondary", "Cancel", () => close()), confirm),
    ], { labelledBy: "attachment-review", onClose: () => { reviewing = false; void attachments.cancel().catch(report); } });
    async function apply(): Promise<void> {
      try {
        const cleaned = await busy(confirm, "Saving…", () => attachments.confirm(plan.plan_sha256));
        close();
        if (card.isConnected) await reloadAfterSave(person);
        toast(cleaned ? (plan.removing ? "File removed." : "Encrypted file added.") : "File removed from the vault; its encrypted disk copy could not be erased.");
      } catch (e) { close(); report(e); }
    }
  }

  function startAdd(): void {
    const title = textField("Title (optional)", "attachment-title");
    const choose = button("primary", "Choose file", () => void pick());
    const close = showDialog([dialogTitle("attachment-add", "Add a file"), title.wrap,
      h("p", { class: "pl-small pl-muted" }, "Choose a document, image or other local file."),
      actions(button("secondary", "Cancel", () => close()), choose)], { labelledBy: "attachment-add" });
    async function pick(): Promise<void> {
      try {
        const plan = await busy(choose, "Choosing…", () => attachments.choose(person, title.input.value));
        close();
        if (plan) review(plan);
      } catch (e) { close(); report(e); }
    }
  }

  async function remove(file: AttachmentView): Promise<void> {
    try { review(await attachments.removeReview(person, file.uuid)); } catch (e) { report(e); }
  }

  function save(file: AttachmentView): void {
    const keep = h("input", { type: "checkbox" });
    const submit = button("primary", "Choose destination", () => void write());
    const close = showDialog([dialogTitle("attachment-save", "Save a copy"),
      h("p", { class: "pl-small" }, `Save ${clean(file.original_name, 120)} as a plaintext file outside the vault.`),
      h("label", { class: "flex items-center gap-2 pl-small" }, keep, "Keep original photo metadata (including location, if present)"),
      actions(button("secondary", "Cancel", () => close()), submit)], { labelledBy: "attachment-save" });
    async function write(): Promise<void> {
      try {
        const saved = await busy(submit, "Saving…", () => attachments.saveCopy(person, file.uuid, keep.checked));
        close(); if (saved) toast("Copy saved.");
      } catch (e) { report(e); }
    }
  }

  function row(file: AttachmentView): HTMLElement {
    const preview = h("div", { class: "flex flex-col gap-2", hidden: true });
    const toggle = button("quiet", "Preview", () => void openPreview());
    const wrapper = h("div", { class: "attachment-row flex flex-col gap-2" },
      h("div", { class: "flex items-start justify-between gap-3" },
        h("div", { class: "min-w-0" }, h("div", { class: "font-semibold break-anywhere" }, clean(file.title, 150)), h("div", { class: "pl-xs pl-muted break-anywhere" }, `${clean(file.original_name, 150)} · ${size(file.size)}`)),
        toggle), preview,
      h("div", { class: "flex flex-wrap gap-2" }, button("outline", "Save a copy", () => save(file), { small: true }), button("quiet", "Remove", () => void remove(file), { small: true })));
    async function openPreview(): Promise<void> {
      if (!preview.hidden) { preview.hidden = true; preview.replaceChildren(); toggle.textContent = "Preview"; return; }
      try {
        const p = await busy(toggle, "Reading…", () => attachments.preview(person, file.uuid));
        if (!wrapper.isConnected) return;
        const safeImage = p.kind === "image" && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(p.value);
        preview.replaceChildren(h("p", { class: "pl-xs pl-muted" }, p.photo_location ? "Location metadata present." : p.photo_metadata ? "Photo metadata present. Location may be included." : "Encrypted original"),
          safeImage ? h("img", { class: "attachment-image", src: p.value, alt: clean(file.title, 100) }) : p.kind === "text" ? h("pre", { class: "attachment-text pl-small whitespace-pre-wrap break-anywhere" }, p.value.split(/\r?\n/).map((line) => clean(line, 40000)).join("\n")) : h("p", { class: "pl-small pl-muted" }, "No in-app preview for this file type or size. Save a copy to open it separately."));
        preview.hidden = false; toggle.textContent = "Hide preview";
      } catch (e) { report(e); }
    }
    return wrapper;
  }

  void attachments.list(person).then((files) => {
    if (card.isConnected) list.replaceChildren(...(files.length ? files.map(row) : [h("p", { class: "pl-small pl-muted" }, "No files attached yet.")]));
  }).catch((e) => { if (card.isConnected) report(e); });

  async function poll(): Promise<void> {
    if (!card.isConnected) return;
    if (!reviewing && !dialogOpen()) {
      try { const plan = await attachments.pollDrop(person); if (plan) review(plan); pollError = false; }
      catch (e) { if (!pollError && card.isConnected) report(e); pollError = true; }
    }
    if (card.isConnected) window.setTimeout(() => void poll(), 500);
  }
  window.setTimeout(() => void poll(), 100);
  return card;
}
