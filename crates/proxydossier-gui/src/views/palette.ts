// The command palette: Ctrl+K, type a name or an action, Enter. People come from the
// same search as the list; actions are a fixed set. Nothing here writes: actions that change the
// vault open their own review step.

import { go, lockNow, report, state } from "../app";
import { clean, h } from "../lib/dom";
import { icon } from "../lib/icons";
import { people, type PersonRowView } from "../lib/ipc";
import { currentTheme, toggleTheme } from "../lib/theme";
import { toast } from "../lib/ui";
import { openNewPerson } from "./edit";
import { backupNow, startMerge } from "./merge";
import { drawProfile, openPerson, pv } from "./people";
import { startShare } from "./share";

interface Action {
  label: string;
  hint: string;
  run: () => void;
}

let openBox: HTMLElement | null = null;

export function paletteOpen(): boolean {
  return openBox !== null;
}

function newNoteForCurrent(): void {
  if (!pv.profile || pv.profile.deleted) return;
  pv.tab = "notes";
  pv.notesSub = "notes";
  pv.editingNote = "new";
  drawProfile();
}

/** Ctrl+Shift+N: start a note for the person on screen. */
export function startNoteShortcut(): void {
  if (pv.profile && !pv.profile.deleted) newNoteForCurrent();
  else toast("Open a person first.");
}

function actionsFor(): Action[] {
  const list: Action[] = [{ label: "New person", hint: "Ctrl+N", run: () => openNewPerson() }];
  const p = pv.profile;
  if (p && !p.deleted) {
    const name = clean(p.display_name, 60);
    list.push({ label: `Add a note to ${name}`, hint: "Ctrl+Shift+N", run: newNoteForCurrent });
    list.push({
      label: `Edit ${name}`,
      hint: "",
      run: () => {
        pv.tab = "overview";
        pv.editingProfile = true;
        drawProfile();
      },
    });
  }
  list.push(
    { label: "Lock vault", hint: "Ctrl+L", run: () => void lockNow().catch(report) },
    { label: currentTheme() === "dark" ? "Switch to light theme" : "Switch to dark theme", hint: "", run: () => void toggleTheme() },
    { label: "Switch vault…", hint: "", run: () => go("picker") },
    { label: "Merge a vault copy…", hint: "", run: () => void startMerge() },
    { label: "Share a copy…", hint: "", run: () => void startShare() },
    { label: "Back up this vault…", hint: "", run: () => void backupNow() },
  );
  return list;
}

export function openPalette(): void {
  if (openBox || !state.open) return;
  const restore = document.activeElement;
  const field = h("input", { type: "text", placeholder: "Type a name or an action", "aria-label": "Command", autocomplete: "off", spellcheck: "false", maxlength: "200" });
  const list = h("div", { class: "palette-list", role: "listbox", "aria-label": "Results" });
  const box = h(
    "div",
    { class: "palette-box", role: "dialog", "aria-modal": "true", "aria-label": "Command palette" },
    h("div", { class: "palette-input" }, h("span", { class: "pl-muted" }, icon("search", 16)), field, h("span", { class: "palette-hint" }, "Esc")),
    list,
  );
  const overlay = h("div", { class: "palette" }, box);
  openBox = overlay;
  let items: { el: HTMLElement; run: () => void }[] = [];
  let at = 0;
  let seq = 0;

  const close = () => {
    overlay.remove();
    openBox = null;
    if (restore instanceof HTMLElement && restore.isConnected) restore.focus();
  };
  const pick = (i: number) => {
    at = Math.max(0, Math.min(items.length - 1, i));
    items.forEach((it, n) => it.el.setAttribute("aria-selected", String(n === at)));
    items[at]?.el.scrollIntoView({ block: "nearest" });
  };
  const runAt = (i: number) => {
    const it = items[i];
    if (!it) return;
    close();
    it.run();
  };

  async function draw(): Promise<void> {
    const q = field.value.trim();
    const mine = ++seq;
    let found: PersonRowView[] = [];
    try {
      if (q) found = (await people.list(q, "", "active", "name")).rows.slice(0, 6);
      else found = (pv.view?.rows ?? []).slice(0, 5);
    } catch {
      found = [];
    }
    if (mine !== seq) return;
    const acts = actionsFor().filter((a) => !q || a.label.toLowerCase().includes(q.toLowerCase()));
    items = [];
    const kids: Node[] = [];
    if (found.length) {
      kids.push(h("div", { class: "pl-overline px-3 pt-2 pb-1" }, "People"));
      for (const r of found) {
        const el = h(
          "button",
          { type: "button", class: "palette-item", role: "option" },
          h("span", { class: "truncate" }, clean(r.name, 80)),
          h("span", { class: "palette-hint" }, items.length === 0 ? "Open  Enter" : clean(r.subtitle ?? "", 40)),
        );
        const run = () => void openPerson(r.uuid);
        items.push({ el, run });
        kids.push(el);
      }
    }
    if (acts.length) {
      kids.push(h("div", { class: "pl-overline px-3 pt-2 pb-1" }, "Actions"));
      for (const a of acts) {
        const el = h("button", { type: "button", class: "palette-item", role: "option" }, h("span", null, a.label), h("span", { class: "palette-hint" }, a.hint));
        items.push({ el, run: a.run });
        kids.push(el);
      }
    }
    if (!kids.length) kids.push(h("p", { class: "pl-small pl-muted px-3 py-2" }, "Nothing matches."));
    list.replaceChildren(...kids);
    items.forEach((it, n) => {
      it.el.addEventListener("mousemove", () => pick(n));
      it.el.addEventListener("click", () => runAt(n));
    });
    pick(0);
  }

  let timer: number | undefined;
  field.addEventListener("input", () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => void draw(), 120);
  });
  overlay.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      close();
    } else if (ev.key === "ArrowDown") {
      ev.preventDefault();
      pick(at + 1);
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      pick(at - 1);
    } else if (ev.key === "Enter") {
      ev.preventDefault();
      runAt(at);
    } else if (ev.key === "Tab") {
      ev.preventDefault();
    }
  });
  overlay.addEventListener("mousedown", (ev) => {
    if (ev.target === overlay) close();
  });
  document.body.appendChild(overlay);
  field.focus();
  void draw();
}

/** Close the palette without running anything (used when the vault locks). */
export function closePalette(): void {
  openBox?.remove();
  openBox = null;
}
