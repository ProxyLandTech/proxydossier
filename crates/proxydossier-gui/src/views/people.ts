// The people list pane and the profile pane of the main window. The sidebar in
// views/main.ts picks which list shows (All people, Recently edited, Archived, a tag). Everything
// shown came out of the vault, so it is only ever set as text (see lib/dom.ts).

import { render, report, state } from "../app";
import { clean, h, initials } from "../lib/dom";
import { icon } from "../lib/icons";
import {
  people,
  type CountsView,
  type HistoryView,
  type PeopleView,
  type PersonRowView,
  type ProfileView,
  type ShowFilter,
} from "../lib/ipc";
import { button } from "../lib/ui";
import { openNewPerson } from "./edit";
import { renderProfile, type Tab } from "./profile";

export const pv: {
  label: string;
  query: string;
  tag: string;
  show: ShowFilter;
  counts: CountsView | null;
  view: PeopleView | null;
  profile: ProfileView | null;
  tab: Tab;
  graphRoot: string | null;
  notesSub: "notes" | "fields";
  openNotes: Set<string>;
  /** `new` while a new note is being written, a note id while that note is open for changes. */
  editingNote: string | null;
  editingProfile: boolean;
  showAdvanced: boolean;
  history: HistoryView[] | null;
  historyFor: string;
  listSeq: number;
  profileSeq: number;
} = {
  label: "",
  query: "",
  tag: "",
  show: "active",
  counts: null,
  view: null,
  profile: null,
  tab: "overview",
  graphRoot: null,
  notesSub: "notes",
  openNotes: new Set(),
  editingNote: null,
  editingProfile: false,
  showAdvanced: false,
  history: null,
  historyFor: "",
  listSeq: 0,
  profileSeq: 0,
};

function resetFor(label: string): void {
  pv.label = label;
  pv.query = "";
  pv.tag = "";
  pv.show = "active";
  pv.counts = null;
  pv.view = null;
  pv.profile = null;
  pv.tab = "overview";
  pv.graphRoot = null;
  pv.notesSub = "notes";
  pv.openNotes = new Set();
  pv.editingNote = null;
  pv.editingProfile = false;
  pv.showAdvanced = false;
  pv.history = null;
  pv.historyFor = "";
  pv.listSeq += 1;
  pv.profileSeq += 1;
}

/** Forget everything shown: called when the vault is locked or another one is opened. */
export function clearPeople(): void {
  resetFor("");
}

let listEl: HTMLElement | null = null;
let profileEl: HTMLElement | null = null;
let searchEl: HTMLInputElement | null = null;

/** Show one list from the sidebar. */
export function selectList(show: ShowFilter): void {
  pv.show = show;
  pv.tag = "";
  pv.query = "";
  render();
}

export function selectTag(tag: string): void {
  pv.tag = pv.tag === tag ? "" : tag;
  pv.show = "active";
  pv.query = "";
  render();
}

export function focusSearch(): void {
  searchEl?.focus();
  searchEl?.select();
}

/** Text with the matching part (marked `[` `]` by search) shown in bold. Text nodes only. */
function highlight(snippet: string): (Node | string)[] {
  const out: (Node | string)[] = [];
  const text = clean(snippet, 240);
  let last = 0;
  for (const m of text.matchAll(/\[([^\]]*)\]/g)) {
    const at = m.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    out.push(h("span", { class: "font-semibold text-link" }, m[1] ?? ""));
    last = at + m[0].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function row(p: PersonRowView): HTMLElement {
  const selected = pv.profile?.uuid === p.uuid;
  let sub: (Node | string)[];
  if (p.snippet) sub = highlight(p.snippet);
  else if (p.subtitle) sub = [clean(p.subtitle, 80)];
  else if (p.status === "archived") sub = ["Archived"];
  else sub = [];
  return h(
    "button",
    {
      type: "button",
      class: `person-row${p.status === "archived" ? " person-row--locked" : ""}`,
      role: "listitem",
      "data-uuid": p.uuid,
      "aria-current": selected ? "true" : "false",
      onClick: () => void openPerson(p.uuid),
    },
    h("span", { class: "pl-avatar" }, initials(p.name)),
    h(
      "span",
      { class: "flex min-w-0 flex-1 flex-col" },
      h("span", { class: "person-name pl-md font-medium truncate" }, clean(p.name, 80)),
      sub.length ? h("span", { class: "pl-xs pl-muted truncate" }, sub) : null,
    ),
  );
}

function emptyList(): HTMLElement {
  if (pv.query) return h("p", { class: "pl-small pl-muted p-3" }, "Nobody matches that search.");
  if (pv.show === "active" && !pv.tag) {
    return h(
      "div",
      { class: "flex flex-col items-start gap-3 p-3" },
      h("p", { class: "pl-small pl-muted" }, "No people yet."),
      button("primary", [icon("plus", 16), "New person"], () => openNewPerson()),
    );
  }
  const what: Record<ShowFilter, string> = {
    active: "Nobody has this tag.",
    recent: "Nobody was changed in the last two weeks.",
    archived: "Nobody is archived.",
    deleted: "Nothing is in the deleted items.",
  };
  return h("p", { class: "pl-small pl-muted p-3" }, what[pv.show]);
}

async function refreshList(): Promise<void> {
  const seq = ++pv.listSeq;
  try {
    const view = await people.list(pv.query, pv.tag, pv.show, pv.show === "recent" ? "updated" : "name");
    if (seq !== pv.listSeq) return;
    pv.view = view;
    drawList();
  } catch (e) {
    if (seq === pv.listSeq) report(e);
  }
}

function drawList(): void {
  if (!listEl || !pv.view) return;
  const rows = pv.view.rows.map(row);
  if (rows.length === 0) rows.push(emptyList());
  if (pv.view.truncated) {
    rows.push(
      h(
        "p",
        { class: "pl-xs pl-muted px-3 py-2" },
        pv.view.searching ? "Showing the best matches only. Type more to narrow the search." : "Showing the first 500. Search or pick a tag to find others.",
      ),
    );
  }
  listEl.replaceChildren(...rows);
}

/** Open one person's profile. */
export async function openPerson(uuid: string, keepTab = false): Promise<void> {
  const seq = ++pv.profileSeq;
  try {
    const p = await people.get(uuid);
    if (seq !== pv.profileSeq) return;
    const other = pv.profile?.uuid !== p.uuid;
    pv.profile = p;
    if (other) {
      if (!keepTab) pv.tab = "overview";
      pv.graphRoot = null;
      pv.openNotes = new Set(p.notes.filter((n) => n.pinned).slice(0, 1).map((n) => n.uuid));
      pv.editingNote = null;
      pv.editingProfile = false;
      pv.showAdvanced = false;
      pv.history = null;
      pv.historyFor = "";
    }
    drawProfile();
    if (profileEl) profileEl.scrollTop = other ? 0 : profileEl.scrollTop;
    for (const el of listEl?.querySelectorAll<HTMLElement>(".person-row") ?? []) {
      el.setAttribute("aria-current", el.dataset.uuid === p.uuid ? "true" : "false");
    }
  } catch (e) {
    if (seq === pv.profileSeq) report(e);
  }
}

/** Draw the profile pane again from what is held (after a tab change, for example). */
export function drawProfile(): void {
  if (!profileEl) return;
  profileEl.replaceChildren(pv.profile ? renderProfile(pv.profile) : emptyProfile());
}

/** After a save: read counts, the list and the person again. */
export async function reloadAfterSave(personUuid: string | null): Promise<void> {
  pv.editingNote = null;
  pv.editingProfile = false;
  pv.history = null;
  pv.historyFor = "";
  if (personUuid && pv.profile?.uuid !== personUuid) {
    pv.profile = null;
  }
  render();
  if (personUuid) await openPerson(personUuid, true);
}

function emptyProfile(): HTMLElement {
  return h(
    "div",
    { class: "flex h-full items-center justify-center p-10" },
    h(
      "div",
      { class: "flex max-w-sm flex-col items-center gap-2 text-center" },
      h("span", { class: "flex size-12 items-center justify-center rounded-full bg-tint text-link" }, icon("users", 22)),
      h("div", { class: "pl-heading" }, "Pick a person"),
      h("p", { class: "pl-small pl-muted" }, "Choose someone from the list to see everything stored about them, and where each fact came from."),
    ),
  );
}

export function renderPeople(): HTMLElement[] {
  const open = state.open;
  if (!open) return [];
  if (pv.label !== open.label) resetFor(open.label);

  searchEl = h("input", {
    type: "search",
    class: "pl-input",
    placeholder: "Search",
    "aria-label": "Search people",
    value: pv.query,
    maxlength: "200",
  });
  listEl = h("div", { class: "flex min-h-0 flex-1 flex-col gap-0.5 overflow-auto", role: "list", "aria-label": "People" });
  profileEl = h("section", { class: "profile-pane", "aria-live": "polite" });

  let timer: number | undefined;
  searchEl.addEventListener("input", () => {
    window.clearTimeout(timer);
    const value = searchEl?.value ?? "";
    timer = window.setTimeout(() => {
      pv.query = value.trim();
      void refreshList();
    }, 200);
  });
  searchEl.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      listEl?.querySelector<HTMLElement>(".person-row")?.focus();
    }
  });
  listEl.addEventListener("keydown", (ev) => {
    if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp") return;
    const rows = Array.from(listEl?.querySelectorAll<HTMLElement>(".person-row") ?? []);
    const at = rows.indexOf(document.activeElement as HTMLElement);
    const next = rows[ev.key === "ArrowDown" ? at + 1 : at - 1];
    if (next) {
      ev.preventDefault();
      next.focus();
    } else if (ev.key === "ArrowUp" && at === 0) {
      ev.preventDefault();
      searchEl?.focus();
    }
  });

  if (pv.view) drawList();
  drawProfile();
  void refreshList();

  const listPane = h(
    "div",
    { class: "list-pane" },
    h("div", { class: "search-wrap" }, searchEl, h("span", { class: "search-kbd" }, "Ctrl+K")),
    listEl,
  );
  return [listPane, profileEl];
}
