// Vault picker (launch). Lists the known vaults, opens the selected one with its passphrase,
// adds an existing vault to the list.

import { go, refreshVaults, report, state } from "../app";
import { clean, h } from "../lib/dom";
import { icon } from "../lib/icons";
import { startCreate } from "./create";
import { AppError, vaults, type VaultEntry } from "../lib/ipc";
import { actions, badge, busy, button, dialogTitle, secretField, showDialog, textField, toast } from "../lib/ui";

/** The vault the picker should select next time it is drawn (after an add, for example). */
let preferred: string | null = null;

function initialSelection(entries: VaultEntry[]): string | null {
  const usable = entries.filter((e) => e.files_present);
  const pick =
    usable.find((e) => preferred !== null && e.label.toLowerCase() === preferred.toLowerCase()) ??
    usable.find((e) => e.is_default) ??
    usable[0];
  return pick ? pick.label : null;
}

function vaultRow(entry: VaultEntry, selected: boolean, onSelect: () => void): HTMLButtonElement {
  const missing = !entry.files_present;
  const tag = entry.is_open
    ? badge("blue", "Open now")
    : missing
      ? badge("grey", "Missing")
      : entry.is_default
        ? badge(selected ? "white" : "blue", "Default")
        : null;
  return h(
    "button",
    {
      type: "button",
      class: "vault-row",
      role: "radio",
      "aria-checked": selected ? "true" : "false",
      disabled: missing,
      "data-label": entry.label,
      onClick: onSelect,
    },
    h("span", { class: `vault-icon${missing ? " vault-icon--missing" : ""}` }, icon("lock", 18)),
    h(
      "span",
      { class: "flex min-w-0 flex-1 flex-col gap-0.5" },
      h("span", { class: "pl-heading truncate" }, clean(entry.label, 64)),
      h("span", { class: "pl-small pl-muted truncate" }, missing ? `Not found: ${entry.path}` : entry.path),
    ),
    tag,
  );
}

export function renderPicker(): HTMLElement {
  const entries = state.vaults.entries;
  let selected = initialSelection(entries);
  preferred = null;

  const pass = secretField(selected ? `Passphrase for ${selected}` : "Passphrase", "picker-pass");
  const openBtn = button("primary", selected ? `Open ${selected}` : "Open", () => void doOpen(), {
    block: true,
    disabled: !selected,
  });

  const rows = entries.map((e) =>
    vaultRow(e, e.label === selected, () => {
      selected = e.label;
      for (const r of rowEls) r.setAttribute("aria-checked", r.dataset.label === selected ? "true" : "false");
      pass.setLabel(`Passphrase for ${e.label}`);
      openBtn.textContent = `Open ${e.label}`;
      openBtn.disabled = false;
      pass.clearError();
      pass.input.focus();
    }),
  );
  const rowEls = rows;

  async function doOpen(): Promise<void> {
    if (!selected) return;
    const label = selected;
    const passphrase = pass.take();
    if (passphrase.length === 0) {
      pass.showError("Type the passphrase for this vault.");
      pass.input.focus();
      return;
    }
    pass.clearError();
    const before = state.open?.label ?? null;
    try {
      const opened = await busy(openBtn, "Opening…", () => vaults.open(label, passphrase));
      state.open = opened;
      state.proposal = null;
      await refreshVaults();
      go("main");
      toast(before && before !== opened.label ? `${before} is locked. ${opened.label} is open.` : `${opened.label} is open.`);
    } catch (e) {
      if (e instanceof AppError && e.kind === "unlock") {
        pass.showError("That passphrase did not open this vault.");
      } else if (e instanceof AppError) {
        pass.showError(e.message);
      } else {
        report(e);
      }
      pass.input.focus();
    }
  }

  pass.input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") void doOpen();
  });

  const hasEntries = entries.length > 0;
  const card = h(
    "div",
    { class: "pl-card flex w-full max-w-[552px] flex-col gap-5 p-10", style: undefined },
    h("div", { class: "flex flex-col items-center gap-4" }, h("span", { class: "pl-logo" }, "PD"),
      h("div", { class: "flex flex-col items-center gap-1.5 text-center" },
        h("h1", { class: "pl-title-xl" }, "ProxyDossier"),
        h("p", { class: "pl-muted" }, hasEntries ? "Choose a vault to open" : "Add a vault to get started"),
      ),
    ),
    hasEntries
      ? h("div", { class: "flex flex-col gap-2.5", role: "radiogroup", "aria-label": "Your vaults" },
          h("div", { class: "pl-overline" }, "Your vaults"), rows)
      : h("div", { class: "pl-note pl-note--tint pl-small" },
          "No vaults are on this computer's list yet. Add a vault you already have, or create a new one."),
    hasEntries ? pass.wrap : null,
    hasEntries ? openBtn : null,
    h("div", { class: "flex gap-3" },
      button("secondary", "Add an existing vault…", () => void addExisting(), { block: true }),
      button("secondary", "Create a new vault", () => createVault(), { block: true }),
    ),
    h("p", { class: "pl-small pl-muted text-center" },
      "This list keeps names and locations only. Passphrases are never saved."),
  );

  const back = state.open
    ? h("div", { class: "absolute left-6 top-6" },
        button("quiet", [icon("back", 16), `Back to ${state.open.label}`], () => go("main")))
    : null;

  const screen = h("div", { class: "app-backdrop relative flex h-full items-center justify-center overflow-auto p-6" }, back, card);
  queueMicrotask(() => (hasEntries && selected ? pass.input : openBtn).focus());
  return screen;
}

async function addExisting(): Promise<void> {
  let picked;
  try {
    picked = await vaults.chooseExisting();
  } catch (e) {
    report(e);
    return;
  }
  if (!picked) return;
  const first = state.vaults.entries.length === 0;
  const suggestion = /^[A-Za-z0-9 ._-]{1,64}$/.test(picked.folder_name) && picked.folder_name !== "ProxyDossier" ? picked.folder_name : "Main";
  const label = textField("Label", "add-label", suggestion);
  const makeDefault = h("input", { type: "checkbox", id: "add-default", checked: first, disabled: first, class: "size-4 accent-[var(--pl-accent)]" });
  const addBtn = button("primary", "Add to the list", () => void doAdd());
  const close = showDialog(
    [
      dialogTitle("add-title", "Add a vault to the list"),
      h("p", { class: "pl-muted" }, "File: ", h("span", { class: "break-anywhere text-ink" }, `${clean(picked.folder_name, 80)} / ${clean(picked.file_name, 80)}`)),
      label.wrap,
      h("p", { class: "pl-small pl-muted -mt-2" }, "A name you choose for it: letters, digits, spaces, dots, dashes or underscores."),
      h("label", { class: "flex items-center gap-2.5 pl-small", for: "add-default" }, makeDefault,
        first ? "This will be your default vault." : "Make this my default vault"),
      actions(button("secondary", "Cancel", () => close()), addBtn),
    ],
    { labelledBy: "add-title", width: 480 },
  );
  label.input.select();
  label.input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") void doAdd();
  });

  async function doAdd(): Promise<void> {
    const name = label.input.value.trim();
    try {
      state.vaults = await busy(addBtn, "Adding…", () => vaults.add(name, makeDefault.checked));
      preferred = name;
      close();
      go(state.screen === "main" ? "main" : "picker");
      toast(`${name} was added to the list.`);
    } catch (e) {
      label.showError(e instanceof AppError ? e.message : "That vault could not be added.");
    }
  }
}

function createVault(): void {
  void startCreate((label) => {
    void vaults.list().then((v) => {
      state.vaults = v;
      preferred = label;
      go(state.screen === "main" ? "main" : "picker");
    }).catch(report);
  });
}
