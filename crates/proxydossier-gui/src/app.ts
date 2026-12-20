// App state and screen switching. Screens: the vault picker (launch), the main window (sidebar,
// people list, profile), and the Diff/Merge window. Dialogs sit on top of whichever screen is
// showing. Keyboard: Ctrl+K command palette, Ctrl+N new person, Ctrl+Shift+N new note for the
// person on screen, Ctrl+L lock (works everywhere, dialogs included).

import { h } from "./lib/dom";
import { AppError, vaults, type OpenView, type ProposalView, type VaultsView } from "./lib/ipc";
import { dialogOpen, toast } from "./lib/ui";
import { clearEditCache, openNewPerson } from "./views/edit";
import { renderMain } from "./views/main";
import { renderMerge } from "./views/merge";
import { closePalette, openPalette, paletteOpen, startNoteShortcut } from "./views/palette";
import { clearPeople } from "./views/people";
import { renderPicker } from "./views/picker";

export type Screen = "picker" | "main" | "merge";

export const state: {
  screen: Screen;
  vaults: VaultsView;
  open: OpenView | null;
  proposal: ProposalView | null;
} = {
  screen: "picker",
  vaults: { entries: [], open: null },
  open: null,
  proposal: null,
};

let root: HTMLElement;

export function render(): void {
  let view: HTMLElement;
  switch (state.screen) {
    case "main":
      view = state.open ? renderMain() : renderPicker();
      break;
    case "merge":
      view = state.open && state.proposal ? renderMerge(state.proposal) : renderMain();
      break;
    default:
      view = renderPicker();
  }
  root.replaceChildren(view);
}

export function go(screen: Screen): void {
  state.screen = screen;
  render();
}

export async function refreshVaults(): Promise<void> {
  state.vaults = await vaults.list();
}

export async function refreshOpen(): Promise<void> {
  state.open = await vaults.status();
}

/** Lock the open vault and return to the picker. Everything shown from it is dropped. */
export async function lockNow(): Promise<void> {
  await vaults.lock();
  state.open = null;
  state.proposal = null;
  clearPeople();
  clearEditCache();
  closePalette();
  document.querySelectorAll(".pl-overlay").forEach((n) => n.remove());
  await refreshVaults();
  go("picker");
  toast("Vault locked.");
}

/** Show an error from a command in plain words. */
export function report(e: unknown): void {
  toast(e instanceof AppError ? e.message : "Something went wrong.");
}

function onKey(ev: KeyboardEvent): void {
  const ctrl = ev.ctrlKey || ev.metaKey;
  if (!ctrl || ev.altKey) return;
  const key = ev.key.toLowerCase();
  if (key === "l" && state.open) {
    ev.preventDefault();
    void lockNow().catch(report);
    return;
  }
  // The rest only on the main window, with no dialog or palette in front.
  if (state.screen !== "main" || !state.open || dialogOpen() || paletteOpen()) return;
  if (key === "k") {
    ev.preventDefault();
    openPalette();
  } else if (key === "n" && ev.shiftKey) {
    ev.preventDefault();
    startNoteShortcut();
  } else if (key === "n") {
    ev.preventDefault();
    openNewPerson();
  }
}

export async function start(el: HTMLElement): Promise<void> {
  root = el;
  root.className = "pl-root h-full";
  document.addEventListener("keydown", onKey, true);
  try {
    await refreshVaults();
    await refreshOpen();
  } catch (e) {
    root.replaceChildren(
      h(
        "div",
        { class: "app-backdrop h-full flex items-center justify-center p-6" },
        h("div", { class: "pl-card p-8 max-w-md" }, h("p", null, e instanceof AppError ? e.message : "The app could not start.")),
      ),
    );
    return;
  }
  state.screen = state.open ? "main" : "picker";
  render();
}
