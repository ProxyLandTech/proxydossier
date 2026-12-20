// The profile pane: header, the Overview / Sources / Notes / History tabs and the inline Edit profile form. Text from the vault is set as text only.

import { report } from "../app";
import { clean, h, initials } from "../lib/dom";
import { icon } from "../lib/icons";
import { people, type CiteView, type FieldView, type NoteView, type ProfileView } from "../lib/ipc";
import { button } from "../lib/ui";
import { deleteNote, openAddField, openAddSection, openAlias, openRelationship, openTags, removeRelationship, renderEditForm, renderNoteEditor, saveNote } from "./edit";
import { drawProfile, openPerson, pv, selectTag } from "./people";
import { renderGraph } from "./graph";
import { renderAttachments } from "./attachments";
import { openExport } from "./export";

export type Tab = "overview" | "sources" | "notes" | "graph" | "history";

/** Field keys shown on the Contact and Work cards; every other field is on the Fields list. */
export const CONTACT_KEYS = ["email", "phone", "url", "address", "city", "region", "country"];
export const WORK_KEYS = ["employer", "job_title", "occupation"];

const KIND: Record<string, string> = {
  url: "Web page",
  document: "Document",
  record: "Record",
  interview: "Interview",
  observation: "Observation",
  other: "Other",
};
export const TYPE_NAMES: Record<string, string> = {
  text: "Short text",
  long_text: "Long text",
  choice: "Dropdown",
  person: "Person",
  date: "Date",
  number: "Number",
  bool: "Yes / No",
  url: "Link",
  email: "Email",
  phone: "Phone",
  json: "Data",
};
const ALIAS_NAMES: Record<string, string> = {
  aka: "Also known as",
  legal: "Legal name",
  maiden: "Maiden name",
  nickname: "Nickname",
  handle: "Handle",
  transliteration: "Other spelling",
  other: "Other name",
};
const ORIGIN: Record<string, string> = {
  gui: "In the app",
  cli: "With pd in a terminal",
  import: "Imported from a file",
  vault_import: "Merged from a vault copy",
  migration: "Vault upgrade",
};

export function when(ms: number): string {
  return ms > 0 ? new Date(ms).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";
}

function whenTime(ms: number): string {
  return ms > 0 ? new Date(ms).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "";
}

/** Where a fact came from: "1 source", the titles in the tooltip, opens the Sources tab. No grade. */
function sourceLink(cites: CiteView[]): HTMLElement | null {
  const titles = [...new Set(cites.map((c) => clean(c.source_title, 80)))];
  if (titles.length === 0) return null;
  return h(
    "button",
    {
      type: "button",
      class: "rate rate--grey",
      title: `${titles.join("\n")}\nOpen Sources to see more.`,
      "aria-label": "Open sources",
      onClick: () => {
        pv.tab = "sources";
        drawProfile();
      },
    },
    titles.length === 1 ? "1 source" : `${titles.length} sources`,
  );
}

function fact(label: string, value: Node | string, right: Node | null = null): HTMLElement {
  return h(
    "div",
    { class: "fact" },
    h("div", { class: "fact-label" }, clean(label, 40)),
    h("div", { class: "fact-value" }, value),
    h("div", null, right),
  );
}

function card(title: string, rows: (Node | null)[], action: Node | null = null): HTMLElement | null {
  const kids = rows.filter((r): r is Node => r !== null);
  if (kids.length === 0 && !action) return null;
  return h(
    "div",
    { class: "card flex flex-col gap-1" },
    h("div", { class: "flex items-center justify-between pb-1" }, h("div", { class: "card-title" }, title), action),
    kids,
  );
}

function fieldLabel(f: FieldView): string {
  return f.label ? `${f.field_label} (${f.label})` : f.field_label;
}

function fieldRow(f: FieldView, withType = false): HTMLElement {
  const right = withType ? h("span", { class: "type-chip" }, TYPE_NAMES[f.value_type] ?? "Text") : sourceLink(f.cites);
  const value = f.ref_person ? h("button", { class: "link-btn", type: "button", onClick: () => void openPerson(f.ref_person![0]) }, clean(f.ref_person[1], 120)) : h("span", { class: f.value_type === "long_text" ? "whitespace-pre-wrap" : "" }, f.value_type === "long_text" ? f.value.split(/\r?\n/).map((line) => clean(line, 20000)).join("\n") : clean(f.value, 400));
  return fact(fieldLabel(f), value, right);
}

function personCites(p: ProfileView, field: string): CiteView[] {
  return p.person_cites.filter((c) => c.field === field).map((c) => c.cite);
}

/** The line under the name: job title and employer, else the summary. */
export function subtitle(p: ProfileView): string {
  const first = (key: string) => p.fields.find((f) => f.key === key)?.value ?? "";
  const work = [first("job_title"), first("employer")].filter(Boolean).join(" · ");
  return work || p.summary || "";
}

// ------------------------------------------------------------------ tabs

function overview(p: ProfileView): HTMLElement[] {
  const byKeys = (keys: string[]) =>
    keys.flatMap((k) => p.fields.filter((f) => f.key === k)).map((f) => fieldRow(f));
  const blocks: (HTMLElement | null)[] = [
    card("Contact", byKeys(CONTACT_KEYS)),
    card("Work", byKeys(WORK_KEYS)),
    card(
      "Also known as",
      p.aliases.map((a) =>
        fact(a.platform ? `${ALIAS_NAMES[a.kind] ?? "Other name"} (${clean(a.platform, 20)})` : (ALIAS_NAMES[a.kind] ?? "Other name"), clean(a.value, 200), h("div", { class: "flex items-center gap-2" }, sourceLink(a.cites), p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => openAlias(p, a) }, "Edit"))),
      ),
      p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => openAlias(p) }, "+ Add name"),
    ),
    card(
      "Relationships",
      p.relationships.map((r) =>
        fact(
          r.label,
          h("button", { type: "button", class: "link-btn pl-md", onClick: () => { if (r.other_kind === "person") void openPerson(r.other_uuid); else { pv.graphRoot = r.other_uuid; pv.tab = "graph"; drawProfile(); } } }, clean(r.other_name, 80)),
          h("div", { class: "flex items-center gap-2" }, sourceLink(r.cites), p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => removeRelationship(p, r) }, "Remove")),
        ),
      ),
      p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => openRelationship(p) }, "+ Add relationship"),
    ),
  ];
  const shown = blocks.filter((b): b is HTMLElement => b !== null);
  if (shown.length === 0) {
    shown.push(
      h(
        "div",
        { class: "card pl-small pl-muted" },
        p.deleted ? "Nothing to show." : "Nothing recorded yet. Use Edit profile to add contact and work details.",
      ),
    );
  }
  shown.push(advanced(p));
  return shown;
}

function advanced(p: ProfileView): HTMLElement {
  const toggle = h(
    "button",
    {
      type: "button",
      class: "link-btn",
      "aria-expanded": String(pv.showAdvanced),
      onClick: () => {
        pv.showAdvanced = !pv.showAdvanced;
        drawProfile();
      },
    },
    pv.showAdvanced ? "Hide" : "Show",
  );
  const head = h("div", { class: "flex items-center justify-between" }, h("div", { class: "pl-md pl-muted" }, "Advanced details"), toggle);
  if (!pv.showAdvanced) return h("div", { class: "card" }, head);
  const fullName = [p.given_name, p.middle_name, p.family_name, p.name_suffix].filter((s): s is string => !!s).join(" ");
  const rows: (HTMLElement | null)[] = [
    fullName ? fact("Full name", clean(fullName, 200), sourceLink(personCites(p, "given_name").concat(personCites(p, "family_name")))) : null,
    p.birth_date ? fact("Born", clean(p.birth_date, 20), sourceLink(personCites(p, "birth_date"))) : null,
    p.death_date ? fact("Died", clean(p.death_date, 20), sourceLink(personCites(p, "death_date"))) : null,
    p.summary ? fact("Summary", clean(p.summary, 2000), sourceLink(personCites(p, "summary"))) : null,
    fact(
      "Tags",
      p.tags.length
        ? h(
            "span",
            { class: "flex flex-wrap gap-1.5" },
            p.tags.map((t) =>
              h("button", { type: "button", class: "pl-badge pl-badge--grey", title: "Show only people with this tag", onClick: () => selectTag(t) }, `# ${clean(t, 40)}`),
            ),
          )
        : h("span", { class: "pl-muted" }, "None"),
      p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => openTags(p) }, "Edit"),
    ),
    fact("Status", p.deleted ? "Deleted" : p.status === "archived" ? "Archived" : "Active"),
    fact("Added", when(p.created_at_ms)),
    fact("Last changed", when(p.updated_at_ms)),
    fact("Id", h("span", { class: "pl-mono" }, p.short_id)),
  ];
  return h("div", { class: "card flex flex-col gap-1" }, h("div", { class: "pb-1" }, head), rows);
}

interface SourceGroup {
  id: string;
  title: string;
  kind: string;
  added: number;
  notes: string | null;
  supports: string[];
}

function sources(p: ProfileView): HTMLElement[] {
  const groups = new Map<string, SourceGroup>();
  const add = (c: CiteView, what: string) => {
    let g = groups.get(c.source_id);
    if (!g) {
      g = { id: c.source_id, title: c.source_title, kind: c.source_kind, added: c.source_added_ms, notes: c.source_notes, supports: [] };
      groups.set(c.source_id, g);
    }
    if (!g.supports.includes(what)) g.supports.push(what);
  };
  const personNames: Record<string, string> = {
    display_name: "name",
    given_name: "first name",
    middle_name: "middle name",
    family_name: "last name",
    name_suffix: "suffix",
    birth_date: "birth date",
    death_date: "death date",
    summary: "summary",
  };
  for (const c of p.person_cites) add(c.cite, personNames[c.field] ?? "name");
  for (const f of p.fields) for (const c of f.cites) add(c, f.field_label.toLowerCase());
  for (const a of p.aliases) for (const c of a.cites) add(c, (ALIAS_NAMES[a.kind] ?? "other name").toLowerCase());
  for (const n of p.notes) for (const c of n.cites) add(c, n.title ? `note \u201c${clean(n.title, 40)}\u201d` : "a note");
  for (const r of p.relationships) for (const c of r.cites) add(c, r.label.toLowerCase());

  const list = [...groups.values()].sort((a, b) => b.added - a.added);
  const seg = h("div", { class: "seg", role: "tablist" }, h("button", { type: "button", role: "tab", "aria-selected": "true" }, `Sources  ${list.length}`));
  const out: HTMLElement[] = [h("div", null, seg)];
  if (list.length === 0) {
    out.push(h("div", { class: "card pl-small pl-muted" }, "No sources yet. When you add facts, say where they came from and the source shows up here."));
  }
  for (const g of list) {
    out.push(
      h(
        "div",
        { class: "card flex flex-col gap-1" },
        h("div", { class: "card-title break-anywhere" }, clean(g.title, 200)),
        h("div", { class: "pl-xs pl-muted" }, [KIND[g.kind] ?? "Other", g.added ? ` · added ${when(g.added)}` : "", ` · supports ${g.supports.join(", ")}`]),
        g.notes ? h("div", { class: "pl-md break-anywhere" }, clean(g.notes, 1000)) : null,
      ),
    );
  }
  return out;
}

function notesTab(p: ProfileView): HTMLElement[] {
  const segBtn = (key: "notes" | "fields", label: string, n: number) =>
    h(
      "button",
      {
        type: "button",
        role: "tab",
        "aria-selected": String(pv.notesSub === key),
        onClick: () => {
          pv.notesSub = key;
          drawProfile();
        },
      },
      `${label}  ${n}`,
    );
  const seg = h("div", { class: "seg", role: "tablist" }, segBtn("notes", "Notes", p.notes.length), segBtn("fields", "Fields", p.fields.length));
  const out: HTMLElement[] = [h("div", null, seg)];
  if (pv.notesSub === "fields") {
    const defs = new Map(p.field_defs.map((d) => [d.key, d]));
    for (const f of p.fields) if (!defs.has(f.key)) defs.set(f.key, { key: f.key, label: f.field_label, value_type: f.value_type, section: f.section, options: f.options, scope: "all", scope_tag: null, scope_person: null });
    const sections: (string | null)[] = [...new Set([...p.field_sections, ...Array.from(defs.values()).flatMap((d) => d.section ? [d.section] : [])]), null];
    for (const section of sections) {
      const rows: HTMLElement[] = [];
      for (const d of defs.values()) {
        if (d.section !== section) continue;
        const values = p.fields.filter((f) => f.key === d.key);
        if (!values.length) {
          rows.push(fact(d.label, h("span", { class: "pl-muted" }, "Empty"), h("div", { class: "flex items-center gap-2" }, h("span", { class: "type-chip" }, TYPE_NAMES[d.value_type] ?? d.value_type), p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => openAddField(p, undefined, d) }, "Add"))));
        }
        for (const f of values) rows.push(h("div", { class: "flex items-center gap-3" }, h("div", { class: "flex-1 min-w-0" }, fieldRow(f, true)), p.deleted ? null : h("button", { class: "link-btn", type: "button", onClick: () => openAddField(p, undefined, d, f) }, "Edit")));
      }
      const c = card(section ?? "Other fields", rows.length ? rows : [h("p", { class: "pl-small pl-muted" }, "No fields in this section.")]);
      if (c) out.push(c);
    }
    if (!p.deleted) {
      out.push(h("div", { class: "flex gap-2" }, button("primary", [icon("plus", 16), "Add field"], () => openAddField(p)), button("outline", [icon("plus", 16), "Add section"], () => openAddSection(p))));
    }
    return out;
  }

  out.push(
    h(
      "div",
      { class: "flex items-center justify-between gap-3" },
      h("p", { class: "pl-small pl-muted" }, "As many notes as you want. Pinned notes stay at the top."),
      p.deleted
        ? null
        : button("primary", [icon("plus", 16), "New note"], () => {
            pv.editingNote = "new";
            drawProfile();
          }, { disabled: pv.editingNote === "new" }),
    ),
  );
  if (pv.editingNote === "new") out.push(renderNoteEditor(p, null));
  if (p.notes.length === 0 && pv.editingNote !== "new") {
    out.push(h("div", { class: "card pl-small pl-muted" }, "No notes yet."));
  }
  for (const n of p.notes) out.push(noteCard(p, n));
  return out;
}

function noteCard(p: ProfileView, n: NoteView): HTMLElement {
  const open = pv.openNotes.has(n.uuid);
  const firstLine = n.body.split(/\r?\n/).find((l) => l.trim()) ?? "";
  const head = h(
    "button",
    {
      type: "button",
      class: "note-head",
      "aria-expanded": String(open),
      onClick: () => {
        if (open) pv.openNotes.delete(n.uuid);
        else pv.openNotes.add(n.uuid);
        if (pv.editingNote === n.uuid) pv.editingNote = null;
        drawProfile();
      },
    },
    h(
      "span",
      { class: "flex min-w-0 flex-1 flex-col gap-0.5" },
      h("span", { class: "pl-md font-semibold break-anywhere" }, n.title ? clean(n.title, 120) : "Note"),
      open
        ? h("span", { class: "pl-xs pl-muted" }, `${n.pinned ? "Pinned · " : ""}edited ${when(n.updated_at_ms)}`)
        : [
            h("span", { class: "pl-small truncate" }, clean(firstLine, 160)),
            h("span", { class: "pl-xs pl-muted" }, `${n.pinned ? "Pinned · " : ""}${when(n.updated_at_ms)}`),
          ],
    ),
    h("span", { class: "pl-muted pt-1" }, icon(open ? "up" : "down", 14)),
  );
  const parts: Node[] = [head];
  if (open) {
    if (pv.editingNote === n.uuid) {
      parts.push(h("div", { class: "px-4 pb-4" }, renderNoteEditor(p, n)));
    } else {
      parts.push(
        h(
          "div",
          { class: "flex flex-col gap-3 px-4 pb-4" },
          h("div", { class: "flex flex-col gap-1 break-anywhere pl-md" }, n.body.split(/\r?\n/).slice(0, 400).map((line) => h("p", { class: "min-h-[1em]" }, clean(line, 2000)))),
          p.deleted
            ? null
            : h(
                "div",
                { class: "flex items-center justify-end gap-2" },
                button("outline", n.pinned ? "Unpin" : "Pin", () => void saveNote(p, n, { title: n.title, body: n.body, pinned: !n.pinned }), { small: true }),
                button("outline", "Delete", () => void deleteNote(p, n), { small: true }),
                button("primary", [icon("edit", 14), "Edit"], () => {
                  pv.editingNote = n.uuid;
                  drawProfile();
                }, { small: true }),
              ),
        ),
      );
    }
  }
  return h("div", { class: "note-card", "data-open": String(open) }, parts);
}

function historyTab(p: ProfileView): HTMLElement[] {
  if (pv.historyFor !== p.uuid) {
    pv.historyFor = p.uuid;
    pv.history = null;
    void people
      .history(p.uuid)
      .then((h2) => {
        if (pv.profile?.uuid !== p.uuid) return;
        pv.history = h2;
        if (pv.tab === "history") drawProfile();
      })
      .catch(report);
  }
  if (!pv.history) return [h("div", { class: "card pl-small pl-muted" }, "Reading the history…")];
  if (pv.history.length === 0) return [h("div", { class: "card pl-small pl-muted" }, "No saved changes found for this person.")];
  return [
    h("p", { class: "pl-small pl-muted" }, "Every confirmed change to this person, newest first. Values are not kept here, only what kind of change it was."),
    ...pv.history.map((e) =>
      h(
        "div",
        { class: "card flex flex-col gap-0.5" },
        h("div", { class: "flex items-center justify-between gap-3" }, h("div", { class: "pl-md font-semibold" }, whenTime(e.confirmed_at_ms)), h("span", { class: "pl-badge pl-badge--grey" }, ORIGIN[e.origin] ?? "Other")),
        h("div", { class: "pl-small" }, friendlySummary(e.summary, e.action)),
      ),
    ),
  ];
}

const SINGULAR: Record<string, string> = {
  aliases: "alias",
  fields: "field",
  tags: "tag",
  notes: "note",
  relationships: "relationship",
  sources: "source",
  citations: "citation",
  "person fields": "person field",
  "status changes": "status change",
};

/** "updated 1 person; 0 aliases, 2 fields, ..., 1 notes removed" as plain words, skipping zeros. */
export function friendlySummary(summary: string, action: string): string {
  if (action === "purge") return "Erased for good.";
  const [verb, rest = ""] = summary.split("; ");
  const parts = rest
    .split(", ")
    .map((s) => s.trim())
    .filter((s) => s && !/^0 /.test(s))
    .map((s) => {
      const m = /^1 (.+?)( removed| cleared)?$/.exec(s);
      if (!m) return s;
      const word = m[1] ?? "";
      return `1 ${SINGULAR[word] ?? word}${m[2] ?? ""}`;
    });
  const head = verb ? verb.charAt(0).toUpperCase() + verb.slice(1) : "Changed";
  return parts.length ? `${clean(head, 60)}: ${clean(parts.join(", "), 300)}.` : `${clean(head, 60)}.`;
}

// ------------------------------------------------------------------ profile

export function renderProfile(p: ProfileView): HTMLElement {
  const sub = subtitle(p);
  const header = h(
    "div",
    { class: "flex items-start gap-4" },
    h("span", { class: "pl-avatar pl-avatar--xl" }, initials(p.display_name)),
    h(
      "div",
      { class: "min-w-0 flex-1 pt-1" },
      h("h1", { class: "profile-name break-anywhere" }, clean(p.display_name, 120)),
      sub ? h("div", { class: "pl-md pl-muted pt-1 break-anywhere" }, clean(sub, 200)) : null,
    ),
    p.deleted || pv.editingProfile
      ? null
      : h("div",{class:"flex flex-col gap-2"},button("outline", "Edit profile", () => {
          pv.tab = "overview";
          pv.editingProfile = true;
          drawProfile();
        }),button("outline","Export",()=>openExport(p))),
  );

  const tab = (key: Tab, label: string) =>
    h(
      "button",
      {
        type: "button",
        class: "tab",
        role: "tab",
        "aria-selected": String(pv.tab === key),
        onClick: () => {
          if (pv.tab === key) return;
          pv.tab = key;
          drawProfile();
        },
      },
      label,
    );
  const tabs = h("div", { class: "tabs", role: "tablist", "aria-label": "Profile sections" }, tab("overview", "Overview"), tab("sources", "Sources"), tab("notes", "Notes"), tab("graph", "Graph"), tab("history", "History"));

  const banner = p.deleted
    ? h("div", { class: "pl-note pl-note--warn pl-small" }, "This person is in the deleted items. Restore them with pd person restore in a terminal.")
    : p.status === "archived"
      ? h("div", { class: "pl-note pl-note--tint pl-small" }, "Archived: set aside, still found by search.")
      : null;

  let body: HTMLElement[];
  if (pv.tab === "overview" && pv.editingProfile && !p.deleted) body = [renderEditForm(p)];
  else if (pv.tab === "sources") body = [...sources(p), renderAttachments(p)];
  else if (pv.tab === "notes") body = notesTab(p);
  else if (pv.tab === "graph") body = [renderGraph(p)];
  else if (pv.tab === "history") body = historyTab(p);
  else body = overview(p);

  return h("div", { class: "profile-body" }, header, banner, h("div", { class: "pt-1" }, tabs), body);
}
