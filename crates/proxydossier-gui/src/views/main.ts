// Main window: the sidebar (New person, the lists with their counts, tags, the
// vault card and Lock now), the people list and the profile. The vault card opens the vault menu:
// switch vaults (14, 15), merge and share copies, back up, and the light or dark look.

import { go, lockNow, refreshVaults, report, state } from "../app";
import { clean, h } from "../lib/dom";
import { icon } from "../lib/icons";
import { AppError, people, vaults, type ShowFilter, type VaultEntry } from "../lib/ipc";
import { currentTheme, toggleTheme } from "../lib/theme";
import { actions, busy, button, dialogTitle, secretField, showDialog, toast } from "../lib/ui";
import { clearEditCache, openNewPerson } from "./edit";
import { backupNow, startBundleImport, startMerge } from "./merge";
import { clearPeople, pv, renderPeople, selectList, selectTag } from "./people";
import { startShare } from "./share";

function railItem(label: string, count: number | null, current: boolean, onClick: () => void, lead: Node | null = null): HTMLElement {
  return h(
    "button",
    { type: "button", class: "rail-item", "aria-current": current ? "true" : "false", onClick },
    h("span", { class: "flex min-w-0 items-center truncate" }, lead, label),
    count === null ? null : h("span", { class: "rail-count" }, String(count)),
  );
}

function sidebar(): HTMLElement {
  const open = state.open;
  if (!open) return h("aside");
  const lists = h("div", { class: "flex flex-col gap-0.5" });
  const tags = h("div", { class: "flex flex-col gap-0.5" });

  function drawCounts(): void {
    const c = pv.counts;
    const onList = (s: ShowFilter) => !pv.tag && pv.show === s;
    const items: HTMLElement[] = [
      railItem("All people", c?.active ?? null, onList("active"), () => selectList("active")),
      railItem("Recently edited", c?.recent ?? null, onList("recent"), () => selectList("recent")),
      railItem("Archived", c?.archived ?? null, onList("archived"), () => selectList("archived")),
    ];
    if (c && (c.deleted > 0 || pv.show === "deleted")) items.push(railItem("Deleted", c.deleted, onList("deleted"), () => selectList("deleted")));
    lists.replaceChildren(...items);
    const tagList = c?.tags ?? [];
    tags.replaceChildren(
      ...(tagList.length
        ? [
            h("div", { class: "pl-overline px-2.5 pt-5 pb-1.5" }, "Tags"),
            ...tagList.map((t) => railItem(clean(t.name, 40), null, pv.tag === t.name, () => selectTag(t.name), h("span", { class: "rail-tag" }, "#"))),
          ]
        : []),
    );
  }
  drawCounts();
  void people
    .counts()
    .then((c) => {
      if (state.open?.label !== open.label) return;
      pv.counts = c;
      drawCounts();
    })
    .catch(report);

  const card = h(
    "button",
    { type: "button", class: "vault-card-btn", "aria-haspopup": "menu", "aria-expanded": "false", title: "Vault menu" },
    h("div", { class: "pl-small font-semibold" }, `Vault: ${clean(open.label, 64)}`),
    h("div", { class: "pl-xs pl-muted mt-0.5" }, "Unlocked · stored on this PC"),
  );
  const anchor = h("div", { class: "relative" }, card);
  let popover: HTMLElement | null = null;
  const closePopover = () => {
    popover?.remove();
    popover = null;
    card.setAttribute("aria-expanded", "false");
    document.removeEventListener("mousedown", outside, true);
  };
  const outside = (ev: MouseEvent) => {
    if (popover && !popover.contains(ev.target as Node) && !card.contains(ev.target as Node)) closePopover();
  };
  card.addEventListener("click", () => {
    if (popover) {
      closePopover();
      return;
    }
    popover = vaultMenu(closePopover);
    anchor.appendChild(popover);
    card.setAttribute("aria-expanded", "true");
    document.addEventListener("mousedown", outside, true);
    popover.querySelector<HTMLElement>("[aria-current='true'], .pl-menu-item")?.focus();
  });

  return h(
    "aside",
    { class: "rail" },
    h("div", { class: "flex items-center gap-2.5 px-1 pb-5" }, h("span", { class: "pl-logo pl-logo--sm" }, "PD"), h("span", { class: "pl-heading" }, "ProxyDossier")),
    button("primary", [icon("plus", 16), "New person"], () => openNewPerson(), { block: true, title: "New person (Ctrl+N)" }),
    h("div", { class: "pt-4" }, lists),
    tags,
    h("div", { class: "min-h-4 flex-1" }),
    anchor,
    h(
      "button",
      { type: "button", class: "link-btn mt-3 flex items-center gap-1.5 px-1 pl-md", onClick: () => void lockNow().catch(report) },
      icon("lock", 14),
      "Lock now",
      h("span", { class: "pl-xs pl-muted pl-1" }, "Ctrl+L"),
    ),
  );
}

export function renderMain(): HTMLElement {
  if (!state.open) return h("div");
  return h("div", { class: "flex h-full" }, sidebar(), ...renderPeople());
}

function menuItem(ic: string, label: string, onClick: () => void, hint = ""): HTMLElement {
  return h(
    "button",
    { type: "button", class: "pl-menu-item", role: "menuitem", onClick },
    h("span", { class: "pl-muted" }, icon(ic, 16)),
    h("span", { class: "flex-1" }, label),
    hint ? h("span", { class: "pl-xs pl-muted" }, hint) : null,
  );
}

/** The menu above the vault card: switch vaults (14) and the vault-wide actions. */
function vaultMenu(close: () => void): HTMLElement {
  const items = state.vaults.entries.map((e) => {
    const current = e.is_open;
    const stateWord = current ? "Open now" : e.files_present ? "Locked" : "Missing";
    return h(
      "button",
      {
        type: "button",
        class: "pl-menu-item",
        role: "menuitem",
        "aria-current": current ? "true" : "false",
        disabled: !e.files_present,
        onClick: () => {
          close();
          if (!current) confirmSwitch(e);
        },
      },
      h("span", { class: "flex min-w-0 flex-1 flex-col" },
        h("span", { class: `pl-md font-medium truncate${e.files_present ? "" : " pl-muted"}` }, clean(e.label, 64)),
        h("span", { class: "pl-xs pl-muted" }, stateWord)),
      current ? h("span", { class: "text-link" }, icon("check", 16, 2.5)) : null,
    );
  });
  const dark = currentTheme() === "dark";
  const pop = h(
    "div",
    { class: "pl-popover absolute bottom-full left-0 z-40 mb-2 flex w-[300px] flex-col gap-1", role: "menu" },
    h("div", { class: "pl-overline px-2.5 pt-1.5 pb-1" }, "Switch vault"),
    items,
    h("button", { type: "button", class: "pl-menu-item text-link font-medium", role: "menuitem", onClick: () => { close(); go("picker"); } }, "Manage vaults…"),
    h("hr", { class: "pl-divider" }),
    menuItem("merge", "Merge a vault copy…", () => { close(); void startMerge(); }),
    menuItem("merge","Import a structured export…",()=>{close();void startBundleImport();}),
    menuItem("share", "Share a copy…", () => { close(); void startShare(); }),
    menuItem("backup", "Back up this vault…", () => { close(); void backupNow(); }),
    h("hr", { class: "pl-divider" }),
    menuItem(dark ? "sun" : "moon", dark ? "Switch to light theme" : "Switch to dark theme", () => { close(); toggleTheme(); }),
    menuItem("lock", "Lock now", () => { close(); void lockNow().catch(report); }, "Ctrl+L"),
  );
  pop.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") close();
  });
  return pop;
}

/** 15: open another vault. The open one is locked once the new one has opened. */
function confirmSwitch(target: VaultEntry): void {
  const current = state.open?.label ?? "";
  const pass = secretField(`Passphrase for ${target.label}`, "switch-pass");
  const go2 = button("primary", `Lock ${current} and open ${target.label}`, () => void doSwitch());
  const close = showDialog(
    [
      dialogTitle("switch-title", `Open ${target.label}?`),
      h("p", { class: "pl-muted" }, `${current} is locked when ${target.label} opens. Only one vault is open at a time; anything you have not saved yet is dropped.`),
      pass.wrap,
      actions(button("outline", "Cancel", () => close()), go2),
    ],
    { labelledBy: "switch-title", width: 520 },
  );
  pass.input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") void doSwitch();
  });

  async function doSwitch(): Promise<void> {
    const p = pass.take();
    if (!p) {
      pass.showError("Type the passphrase for this vault.");
      return;
    }
    pass.clearError();
    try {
      const opened = await busy(go2, "Opening…", () => vaults.open(target.label, p));
      state.open = opened;
      state.proposal = null;
      clearPeople();
      clearEditCache();
      await refreshVaults();
      close();
      go("main");
      toast(`${current} is locked. ${opened.label} is open.`);
    } catch (e) {
      if (e instanceof AppError && e.kind === "unlock") pass.showError("That passphrase did not open this vault.");
      else pass.showError(e instanceof AppError ? e.message : "The vault could not be opened.");
      pass.input.focus();
    }
  }
}
