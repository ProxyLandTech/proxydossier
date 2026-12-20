// Adding and changing people. Every change goes the same way: the page
// describes it, Rust asks core for a plan (src-tauri/src/edit.rs), the Review changes dialog shows
// what will be written, and only Save writes it (src-tauri/src/confirm.rs). Cancel writes nothing.

import { report } from "../app";
import { clean, h } from "../lib/dom";
import { AppError, edits, people, type EditRequest, type FieldDefinition, type FieldType, type FieldView, type NoteView, type ProfileView, type ReviewView } from "../lib/ipc";
import { actions, busy, button, dialogTitle, showDialog, toast } from "../lib/ui";
import { drawProfile, pv, reloadAfterSave } from "./people";
import { TYPE_NAMES } from "./profile";

// ------------------------------------------------------------------ shared bits

const PERSON_LABELS: Record<string, string> = {
  display_name: "Shown as",
  given_name: "First name",
  middle_name: "Middle name",
  family_name: "Last name",
  name_suffix: "Suffix",
  birth_date: "Born",
  death_date: "Died",
  summary: "Summary",
};

const SOURCE_KINDS: [string, string][] = [
  ["document", "Document"],
  ["url", "Web page"],
  ["record", "Record"],
  ["interview", "Interview or call"],
  ["observation", "Seen in person"],
  ["other", "Other"],
];

let uid = 0;
function nextId(prefix: string): string {
  uid += 1;
  return `${prefix}-${uid}`;
}

function input(label: string, value = "", opts: { placeholder?: string; type?: string } = {}) {
  const id = nextId("f");
  const el = h("input", { id, class: "pl-input", type: opts.type ?? "text", value, placeholder: opts.placeholder, autocomplete: "off", spellcheck: "false", maxlength: "500" });
  const wrap = h("div", { class: "min-w-0" }, h("label", { class: "pl-label", for: id }, label), el);
  return { wrap, el };
}

function select(label: string, options: [string, string][], value: string) {
  const id = nextId("s");
  const el = h("select", { id, class: "pl-select" }, options.map(([v, t]) => h("option", { value: v, selected: v === value }, t)));
  const wrap = h("div", { class: "min-w-0" }, h("label", { class: "pl-label", for: id }, label), el);
  return { wrap, el };
}

/** "Where did this come from": a title and what kind of thing it is. Optional; sources are never graded. */
function sourcePicker(caption: string) {
  const title = input(caption, "", { placeholder: "Optional. For example: Business card, received Dec 14" });
  const kind = select("Kind", SOURCE_KINDS, "document");
  const wrap = h("div", { class: "grid grid-cols-[minmax(0,1fr)_200px] gap-3" }, title.wrap, kind.wrap);
  return {
    wrap,
    value(): EditRequest["cite"] {
      const t = title.el.value.trim();
      if (!t) return null;
      return { kind: kind.el.value, title: t, locator: null };
    },
  };
}

function problemList(list: string[]): HTMLElement {
  return h("div", { class: "pl-note pl-note--danger pl-small flex flex-col gap-1", role: "alert" }, list.map((t) => h("div", null, t)));
}

/** Turn core's problem places ("fields[1].value") into the words on the form. */
function describeProblems(review: ReviewView, req: EditRequest, labels: Map<string, string>): string[] {
  return review.problems.map((p) => {
    const m = /^(\w+)(?:\[(\d+)\])?(?:\.(\w+))?/.exec(p.path);
    const part = m?.[1] ?? "";
    const index = Number(m?.[2] ?? "0");
    const sub = m?.[3] ?? "";
    let where = "";
    if (part === "person") where = PERSON_LABELS[sub] ?? "Name";
    else if (part === "fields") {
      const key = req.add_fields?.[index]?.key ?? "";
      where = labels.get(key) ?? "A field";
    } else if (part === "notes") where = "Note";
    else if (part === "aliases") where = "Other name";
    else if (part === "tags") where = "Tag";
    else if (part === "sources" || part === "cite") where = "Source";
    else where = "This change";
    return `${where}: ${clean(p.message, 160)}`;
  });
}

let fieldTypes: FieldType[] | null = null;
async function loadFieldTypes(): Promise<FieldType[]> {
  if (!fieldTypes) fieldTypes = await edits.fieldTypes();
  return fieldTypes;
}

/** Forget the vault's field list (another vault may open next). */
export function clearEditCache(): void {
  fieldTypes = null;
}

// ------------------------------------------------------------------ review (03)

/**
 * Ask Rust for the plan and show the Review changes dialog. Returns the problems when the plan
 * could not be made (nothing is shown then), or null once the dialog is up.
 */
async function review(req: EditRequest, onSaved: (person: string) => void): Promise<string[] | null> {
  const labels = new Map((await loadFieldTypes()).map((f) => [f.key, f.label]));
  const r = await edits.review(req);
  if (r.problems.length > 0) return describeProblems(r, req, labels);
  if (!r.sha256) {
    toast("Nothing to save: that is already how it is.");
    return [];
  }
  const boxes = r.changes.map((c) => {
    const title = c.kind === "changed" ? `${c.label} will change` : c.kind === "added" ? `${c.label} will be added` : `${c.label} will be removed`;
    const rows: Node[] = [h("div", { class: "change-title" }, clean(title, 120))];
    if (c.before !== null) rows.push(h("div", { class: "pl-md pl-muted" }, "Before"), h("div", { class: "pl-md pl-muted break-anywhere" }, clean(c.before, 400)));
    if (c.after !== null) rows.push(h("div", { class: "pl-md font-semibold" }, c.kind === "added" ? "New" : "After"), h("div", { class: "pl-md font-semibold break-anywhere" }, clean(c.after, 400)));
    return h("div", { class: "change-box" }, rows);
  });
  const name = clean(r.person_name, 80);
  const saveLabel = r.is_new ? "Add person" : r.changes.length === 1 ? "Save 1 change" : `Save ${r.changes.length} changes`;
  const save = button("primary", saveLabel, () => void doSave());
  const close = showDialog(
    [
      dialogTitle("review-title", r.is_new ? `Add ${name}?` : `Review changes to ${name}`),
      h("p", { class: "pl-muted" }, "Nothing is saved until you confirm."),
      r.duplicates.length
        ? h("div", { class: "pl-note pl-note--warn pl-small" }, `This may be someone already in the vault: ${r.duplicates.map((d) => clean(d, 80)).join("; ")}. Check before you add them.`)
        : null,
      r.warnings.length ? h("div", { class: "pl-note pl-note--warn pl-small flex flex-col gap-1" }, r.warnings.map((w) => h("div", null, clean(w, 200)))) : null,
      h("div", { class: "flex flex-col gap-2.5" }, boxes),
      r.source
        ? h("div", { class: "pl-md" }, `Source: ${clean(r.source.title, 120)}`)
        : h("div", { class: "pl-small pl-muted" }, "No source given for these facts."),
      actions(button("outline", "Cancel", () => cancel()), save),
    ],
    { labelledBy: "review-title", width: 480, onClose: () => void edits.cancel().catch(() => undefined) },
  );
  function cancel(): void {
    close();
    void edits.cancel().catch(() => undefined);
  }
  async function doSave(): Promise<void> {
    try {
      const done = await busy(save, "Saving…", () => edits.confirm(r.sha256));
      close();
      toast(r.is_new ? `${name} added.` : "Saved.");
      clearEditCache();
      onSaved(done.person);
    } catch (e) {
      close();
      if (e instanceof AppError && e.kind === "conflict") toast("Someone changed this person while you were looking. Nothing was saved; try again.");
      else report(e);
    }
  }
  return null;
}

// ------------------------------------------------------------------ edit profile (05)

function firstValue(p: ProfileView, key: string): string {
  return p.fields.find((f) => f.key === key)?.value ?? "";
}

/** Has this person's display name been made from the first and last name? Then keep it in step. */
function nameFollowsParts(p: ProfileView): boolean {
  const joined = [p.given_name, p.family_name].filter(Boolean).join(" ");
  return joined === "" || joined === p.display_name;
}

export function renderEditForm(p: ProfileView): HTMLElement {
  const first = input("First name", p.given_name ?? "");
  const last = input("Last name", p.family_name ?? "");
  const follows = nameFollowsParts(p);
  const shown = input("Shown as", p.display_name);
  const email = input("Email", firstValue(p, "email"));
  const phone = input("Phone", firstValue(p, "phone"));
  const employer = input("Employer", firstValue(p, "employer"));
  const job = input("Job title", firstValue(p, "job_title"));
  const src = sourcePicker("Source for these changes");
  const extra: PendingField[] = [];
  const extraList = h("div", { class: "flex flex-col gap-2" });
  const errors = h("div");

  function drawExtra(): void {
    extraList.replaceChildren(
      ...extra.map((x, i) =>
        h(
          "div",
          { class: "flex items-center gap-3 pl-md" },
          h("span", { class: "pl-muted w-[120px] truncate" }, clean(x.label, 40)),
          h("span", { class: "flex-1 break-anywhere" }, clean(x.value, 200)),
          h("button", { type: "button", class: "link-btn", onClick: () => { extra.splice(i, 1); drawExtra(); } }, "Remove"),
        ),
      ),
    );
  }

  const form = h(
    "div",
    { class: "card flex flex-col gap-3" },
    h("div", { class: "card-title" }, "Edit profile"),
    errors,
    h("div", { class: "grid grid-cols-2 gap-3" }, first.wrap, last.wrap),
    follows ? null : shown.wrap,
    email.wrap,
    phone.wrap,
    h("div", { class: "grid grid-cols-2 gap-3" }, employer.wrap, job.wrap),
    extraList,
    h("div", null, h("button", { type: "button", class: "link-btn", onClick: () => openAddField(p, (x) => { extra.push(x); drawExtra(); }) }, "+ Add field")),
    h("hr", { class: "pl-divider" }),
    src.wrap,
  );

  const reviewBtn = button("primary", "Review changes", () => void go());
  const cancelBtn = button("outline", "Cancel", () => {
    pv.editingProfile = false;
    drawProfile();
  });

  async function go(): Promise<void> {
    const req: EditRequest = { person: p.uuid, set: [], clear: [], add_fields: [], remove_fields: [] };
    const set = (field: string, before: string | null, now: string) => {
      const b = before ?? "";
      if (now === b) return;
      if (now === "") req.clear?.push(field);
      else req.set?.push({ field, value: now });
    };
    const g = first.el.value.trim();
    const f = last.el.value.trim();
    set("given_name", p.given_name, g);
    set("family_name", p.family_name, f);
    if (follows) {
      const joined = [g, f].filter(Boolean).join(" ");
      if (joined && joined !== p.display_name) req.set?.push({ field: "display_name", value: joined });
    } else {
      const s = shown.el.value.trim();
      if (!s) {
        errors.replaceChildren(problemList(["Shown as: a person needs a name to show."]));
        return;
      }
      if (s !== p.display_name) req.set?.push({ field: "display_name", value: s });
    }
    const field = (key: string, now: string) => {
      const old = firstValue(p, key);
      if (now === old) return;
      if (old) req.remove_fields?.push({ key, value: old });
      if (now) req.add_fields?.push({ key, value: now });
    };
    field("email", email.el.value.trim());
    field("phone", phone.el.value.trim());
    field("employer", employer.el.value.trim());
    field("job_title", job.el.value.trim());
    req.define_fields = [];
    for (const x of extra) {
      if (x.definition) req.define_fields.push(x.definition);
      else if (x.key) req.add_fields?.push({ key: x.key, value: x.value });
    }
    req.cite = src.value();
    errors.replaceChildren();
    try {
      const problems = await busy(reviewBtn, "Checking…", () => review(req, (who) => void reloadAfterSave(who)));
      if (problems && problems.length) errors.replaceChildren(problemList(problems));
    } catch (e) {
      report(e);
    }
  }

  return h("div", { class: "flex flex-col gap-3" }, form, h("div", { class: "flex justify-end gap-3" }, cancelBtn, reviewBtn));
}

// ------------------------------------------------------------------ new person

export function openNewPerson(): void {
  const first = input("First name");
  const last = input("Last name");
  const email = input("Email");
  const phone = input("Phone");
  const employer = input("Employer");
  const job = input("Job title");
  const tags = input("Tags", "", { placeholder: "work, clients" });
  const src = sourcePicker("Where did you get these details");
  const errors = h("div");
  const add = button("primary", "Review", () => void go());
  const close = showDialog(
    [
      dialogTitle("new-title", "New person"),
      h("p", { class: "pl-muted" }, "Only a name is needed. You can add everything else later."),
      errors,
      h("div", { class: "grid grid-cols-2 gap-3" }, first.wrap, last.wrap),
      email.wrap,
      phone.wrap,
      h("div", { class: "grid grid-cols-2 gap-3" }, employer.wrap, job.wrap),
      tags.wrap,
      src.wrap,
      actions(button("outline", "Cancel", () => close()), add),
    ],
    { labelledBy: "new-title", width: 560 },
  );

  async function go(): Promise<void> {
    const g = first.el.value.trim();
    const f = last.el.value.trim();
    const name = [g, f].filter(Boolean).join(" ");
    if (!name) {
      errors.replaceChildren(problemList(["Type a first or last name."]));
      first.el.focus();
      return;
    }
    const req: EditRequest = { person: null, set: [{ field: "display_name", value: name }], add_fields: [], add_tags: [] };
    if (g) req.set?.push({ field: "given_name", value: g });
    if (f) req.set?.push({ field: "family_name", value: f });
    for (const [key, el] of [["email", email.el], ["phone", phone.el], ["employer", employer.el], ["job_title", job.el]] as const) {
      const v = el.value.trim();
      if (v) req.add_fields?.push({ key, value: v });
    }
    for (const t of tags.el.value.split(",")) {
      const v = t.trim().replace(/^#/, "");
      if (v) req.add_tags?.push(v);
    }
    req.cite = src.value();
    errors.replaceChildren();
    try {
      const problems = await busy(add, "Checking…", () =>
        review(req, (who) => {
          close();
          pv.tab = "overview";
          void reloadAfterSave(who);
        }),
      );
      if (problems && problems.length) errors.replaceChildren(problemList(problems));
    } catch (e) {
      report(e);
    }
  }
}

// ------------------------------------------------------------------ notes (08)

/** The note editor: a new note (`n` null) or changes to an existing one. */
export function renderNoteEditor(p: ProfileView, n: NoteView | null): HTMLElement {
  const title = input("Title", n?.title ?? "", { placeholder: "For example: January quote" });
  const id = nextId("body");
  const body = h("textarea", { id, class: "pl-textarea", rows: "6", "aria-label": "Note" });
  body.value = n?.body ?? "";
  let pinned = n?.pinned ?? false;
  const pin = button("outline", pinned ? "Unpin" : "Pin", () => {
    pinned = !pinned;
    pin.textContent = pinned ? "Unpin" : "Pin";
  }, { small: true });
  const errors = h("div");
  const save = button("primary", "Review & save", () => void go(), { small: true });
  const cancel = button("outline", "Cancel", () => {
    pv.editingNote = null;
    drawProfile();
  }, { small: true });
  async function go(): Promise<void> {
    const text = body.value;
    if (!text.trim()) {
      errors.replaceChildren(problemList(["Write something in the note first."]));
      return;
    }
    const t = title.el.value.trim();
    errors.replaceChildren();
    try {
      const problems = await busy(save, "Checking…", () => saveNoteRequest(p, n, { title: t || null, body: text, pinned }));
      if (problems && problems.length) errors.replaceChildren(problemList(problems));
    } catch (e) {
      report(e);
    }
  }
  const box = h(
    "div",
    { class: n ? "flex flex-col gap-3" : "note-card flex flex-col gap-3 p-4", "data-open": n ? undefined : "true" },
    n ? null : h("div", { class: "card-title" }, "New note"),
    errors,
    title.wrap,
    body,
    h("div", { class: "flex items-center justify-between gap-2" }, h("span", { class: "pl-xs pl-muted" }, "Write as much as you like."), h("div", { class: "flex gap-2" }, cancel, pin, save)),
  );
  queueMicrotask(() => (n ? body : title.el).focus());
  return box;
}

function saveNoteRequest(p: ProfileView, n: NoteView | null, next: { title: string | null; body: string; pinned: boolean }): Promise<string[] | null> {
  // A note is changed by hiding the old one and adding the new text, in one plan.
  const req: EditRequest = { person: p.uuid, add_notes: [next], remove_notes: n ? [n.uuid] : [] };
  return review(req, (who) => void reloadAfterSave(who));
}

/** Pin or unpin (or otherwise change) a note straight from its card. */
export async function saveNote(p: ProfileView, n: NoteView, next: { title: string | null; body: string; pinned: boolean }): Promise<void> {
  try {
    const problems = await saveNoteRequest(p, n, next);
    if (problems && problems.length) toast(problems[0] ?? "That note could not be saved.");
  } catch (e) {
    report(e);
  }
}

export async function deleteNote(p: ProfileView, n: NoteView): Promise<void> {
  try {
    const problems = await review({ person: p.uuid, remove_notes: [n.uuid] }, (who) => void reloadAfterSave(who));
    if (problems && problems.length) toast(problems[0] ?? "That note could not be deleted.");
  } catch (e) {
    report(e);
  }
}

// ------------------------------------------------------------------ add field (09)

interface PendingField {
  key?: string;
  label: string;
  value: string;
  definition?: FieldDefinition;
}

/** Search the same local people index as the command palette. */
function personPicker(p: ProfileView, current?: [string, string] | null) {
  const query = input("Person", "", { placeholder: "Search people…" });
  const results = h("div", { class: "flex flex-col gap-1 max-h-[140px] overflow-auto" });
  const picked = h("div", { class: "pl-small pl-muted" });
  let selected = current?.[0] ?? "";
  let selectedName = current?.[1] ?? "";
  let version = 0;
  function drawPicked(): void { picked.textContent = selectedName ? `Selected: ${clean(selectedName, 100)}` : "Choose a person below."; }
  async function search(): Promise<void> {
    const requested = ++version;
    const response = await people.list(query.el.value.trim(), "", "active", "name");
    if (requested !== version) return;
    results.replaceChildren(...response.rows.filter((r) => r.uuid !== p.uuid).map((r) =>
      h("button", { type: "button", class: "type-btn text-left", onClick: () => { selected = r.uuid; selectedName = r.name; drawPicked(); } }, clean(r.name, 120)),
    ));
  }
  query.el.addEventListener("input", () => void search().catch(report));
  void search().catch(report);
  drawPicked();
  return { wrap: h("div", { class: "flex flex-col gap-2" }, query.wrap, picked, results), value: () => selected, display: () => selectedName };
}

function valueEditor(p: ProfileView, type: string, options: string[], current?: FieldView) {
  if (type === "person") return personPicker(p, current?.ref_person);
  if (type === "choice" || type === "bool") {
    const initial = current?.input_value ?? "";
    const affirmative = ["yes", "true", "1"].includes(initial.toLowerCase());
    const choices: [string, string][] = type === "choice" ? options.map((o) => [o, o]) : [[initial && affirmative ? initial : "yes", "Yes"], [initial && !affirmative ? initial : "no", "No"]];
    const value = select("Value", [["", "Select a value"], ...choices], initial);
    return { wrap: value.wrap, value: () => value.el.value, display: () => value.el.value };
  }
  if (type === "long_text") {
    const id = nextId("long");
    const el = h("textarea", { id, class: "pl-textarea", rows: "4", maxlength: "20000" });
    el.value = current?.value ?? "";
    return { wrap: h("div", null, h("label", { class: "pl-label", for: id }, "Value"), el), value: () => el.value, display: () => el.value };
  }
  const placeholder: Record<string, string> = { date: "YYYY-MM-DD, YYYY-MM or YYYY", number: "For example: 42", url: "https://…", email: "name@example.org", phone: "(503) 555-0142" };
  const value = input("Value", current?.value ?? "", { placeholder: placeholder[type] });
  return { wrap: value.wrap, value: () => value.el.value.trim(), display: () => value.el.value.trim() };
}

/**
 * Add a field. From the Edit profile form, `into` receives the field and it is saved with the
 * rest of the edit; from the Fields list it goes straight to review on its own.
 */
export function openAddField(p: ProfileView, into?: (x: PendingField) => void, existing?: FieldType, current?: FieldView): void {
  showAddField(p, p.tags, into, existing, current);
}

function showAddField(p: ProfileView, tags: string[], into?: (x: PendingField) => void, existing?: FieldType, current?: FieldView): void {
  const types = p.field_defs;
  const registry = select("Field", [["", "Create a new field"], ...types.map((f): [string, string] => [f.key, f.label])], existing?.key ?? "");
  if (existing) registry.el.disabled = true;
  const name = input("Field name", "", { placeholder: "For example: Next check-in" });
  const order = ["text", "long_text", "number", "date", "bool", "choice", "url", "person"];
  let chosenType = "text";
  const typeGrid = h("div", { class: "type-grid", role: "radiogroup", "aria-label": "Type" });
  const section = select("Section", [["", "Other fields"], ...p.field_sections.map((s): [string, string] => [s, s]), ["__new__", "Create a section…"]], "");
  const sectionName = input("New section name");
  const scope = select("Show this field on", [["person", "Just this person"], ...(tags.length ? [["tag", "Everyone tagged"] as [string, string]] : []), ["all", "All people"]], "person");
  const tag = select("Tag", [["", "Select a tag"], ...tags.map((t): [string, string] => [t, `#${t}`])], p.tags[0] ?? "");
  const options = h("textarea", { class: "pl-textarea", rows: "4", placeholder: "One option per line", "aria-label": "Dropdown options" });
  const optionWrap = h("div", null, h("div", { class: "pl-label" }, "Options"), options);
  const definition = h("div", { class: "flex flex-col gap-3" }, name.wrap, h("div", null, h("div", { class: "pl-label" }, "Type"), typeGrid), optionWrap, section.wrap, sectionName.wrap, scope.wrap, tag.wrap);
  const valueWrap = h("div");
  let editor = valueEditor(p, chosenType, []);
  const errors = h("div");
  const src = into ? null : sourcePicker("Source");
  const readOptions = () => options.value.split(/\r?\n/).map((v) => v.trim()).filter(Boolean);
  function drawTypes(): void {
    typeGrid.replaceChildren(
      ...order.map((t) =>
        h(
          "button",
          {
            type: "button",
            class: "type-btn",
            role: "radio",
            "aria-checked": String(t === chosenType),
            onClick: () => {
              chosenType = t;
              drawTypes();
              drawValue();
            },
          },
          TYPE_NAMES[t] ?? t,
        ),
      ),
    );
  }
  function drawValue(): void {
    const known = existing ?? types.find((f) => f.key === registry.el.value);
    definition.hidden = !!known;
    optionWrap.hidden = chosenType !== "choice";
    sectionName.wrap.hidden = section.el.value !== "__new__";
    tag.wrap.hidden = scope.el.value !== "tag";
    editor = valueEditor(p, known?.value_type ?? chosenType, known?.options ?? readOptions(), current);
    valueWrap.replaceChildren(editor.wrap);
  }
  registry.el.addEventListener("change", drawValue);
  options.addEventListener("input", drawValue);
  section.el.addEventListener("change", () => { sectionName.wrap.hidden = section.el.value !== "__new__"; });
  scope.el.addEventListener("change", () => { tag.wrap.hidden = scope.el.value !== "tag"; });
  drawTypes();
  drawValue();

  const addBtn = button("primary", into ? "Add field" : "Review", () => void go());
  const close = showDialog(
    [
      dialogTitle("field-title", current ? "Edit field" : "Add a field"),
      errors,
      existing ? h("div", { class: "pl-md font-semibold" }, clean(existing.label, 64)) : registry.wrap,
      definition,
      valueWrap,
      src ? src.wrap : null,
      actions(current && !into ? button("outline", "Remove", () => void go(true)) : null, button("outline", "Cancel", () => close()), addBtn),
    ],
    { labelledBy: "field-title", width: 520 },
  );

  async function go(remove = false): Promise<void> {
    const key = existing?.key ?? registry.el.value;
    const value = editor.value();
    const label = existing?.label ?? types.find((f) => f.key === key)?.label ?? name.el.value.trim();
    if (!label || (key && !value && !remove)) {
      errors.replaceChildren(problemList([!label ? "Type a field name." : "Enter or select a value."]));
      return;
    }
    const newDef: FieldDefinition | undefined = key ? undefined : { label, value_type: chosenType, section: (section.el.value === "__new__" ? sectionName.el.value.trim() : section.el.value) || null, options: chosenType === "choice" ? readOptions() : [], scope: scope.el.value, scope_tag: scope.el.value === "tag" ? tag.el.value || null : null, value: value || null };
    if (into) {
      into({ key, label, value: newDef ? editor.display() : value, definition: newDef });
      close();
      return;
    }
    errors.replaceChildren();
    try {
      const problems = await busy(addBtn, "Checking…", () =>
        review({ person: p.uuid, add_fields: key && !remove && (!current || current.input_value !== value || src?.value()) ? [{ key, value, label: current?.label, valid_from: current?.valid_from, valid_to: current?.valid_to }] : [], remove_fields: current && (remove || current.input_value !== value) ? [{ key: current.key, value: current.input_value }] : [], define_fields: newDef ? [newDef] : [], cite: !remove && value ? src?.value() ?? null : null }, (who) => {
          close();
          void reloadAfterSave(who);
        }),
      );
      if (problems && problems.length) errors.replaceChildren(problemList(problems));
    } catch (e) {
      report(e);
    }
  }
}

export function openAddSection(p: ProfileView): void {
  const name = input("Section name", "", { placeholder: "For example: Follow-up" });
  const errors = h("div");
  const add = button("primary", "Review", () => void go());
  const close = showDialog([dialogTitle("section-title", "Add a section"), errors, name.wrap, actions(button("outline", "Cancel", () => close()), add)], { labelledBy: "section-title", width: 420 });
  async function go(): Promise<void> {
    try {
      const problems = await busy(add, "Checking…", () => review({ person: p.uuid, create_sections: [name.el.value] }, (who) => { close(); void reloadAfterSave(who); }));
      if (problems?.length) errors.replaceChildren(problemList(problems));
    } catch (e) { report(e); }
  }
}

function detailDialog(p: ProfileView, title: string, content: HTMLElement[], request: () => EditRequest, remove?: () => EditRequest): void {
  const errors = h("div");
  const submit = button("primary", "Review changes", () => void go(request));
  const close = showDialog([dialogTitle("detail-title", title), errors, content,
    actions(remove ? button("outline", "Remove", () => void go(remove)) : null, button("outline", "Cancel", () => close()), submit)], { labelledBy: "detail-title", width: 520 });
  async function go(build: () => EditRequest): Promise<void> {
    try {
      const problems = await busy(submit, "Checking…", () => review({ ...build(), person: p.uuid }, (who) => { close(); void reloadAfterSave(who); }));
      if (problems?.length) errors.replaceChildren(problemList(problems));
    } catch (e) { report(e); }
  }
}

export function openTags(p: ProfileView): void {
  const tags = input("Tags", p.tags.join(", "), { placeholder: "work, clients" });
  detailDialog(p, "Edit tags", [tags.wrap], () => {
    const next = [...new Map(tags.el.value.split(",").map((t) => t.trim().replace(/^#/, "")).filter(Boolean).map((t) => [t.toLowerCase(), t])).values()];
    return { add_tags: next.filter((t) => !p.tags.some((v) => v.toLowerCase() === t.toLowerCase())), remove_tags: p.tags.filter((t) => !next.some((v) => v.toLowerCase() === t.toLowerCase())) };
  });
}

export function openAlias(p: ProfileView, current?: ProfileView["aliases"][number]): void {
  const kind = select("Kind", [["aka", "Also known as"], ["legal", "Legal name"], ["maiden", "Maiden name"], ["nickname", "Nickname"], ["handle", "Handle"], ["transliteration", "Other spelling"], ["other", "Other name"]], current?.kind ?? "aka");
  const value = input("Name", current?.value ?? "");
  const platform = input("Platform (optional)", current?.platform ?? "");
  const src = sourcePicker("Source");
  const remove = current ? () => ({ remove_aliases: [{ kind: current.kind, value: current.value, platform: current.platform ?? "" }] }) : undefined;
  detailDialog(p, current ? "Edit other name" : "Add another name", [kind.wrap, value.wrap, platform.wrap, src.wrap], () => {
    const alias = { kind: kind.el.value, value: value.el.value.trim(), platform: platform.el.value.trim() || null, valid_from: current?.valid_from, valid_to: current?.valid_to };
    if (current && alias.kind === current.kind && alias.value === current.value && alias.platform === current.platform) return {};
    return { ...remove?.(), add_aliases: [alias], cite: src.value() };
  }, remove);
}

export function openRelationship(p: ProfileView): void {
  const kind = select("Relationship", p.relationship_types, p.relationship_types[0]?.[0] ?? "");
  const person = personPicker(p);
  const description = input("Description (optional)");
  const src = sourcePicker("Source");
  detailDialog(p, "Add a relationship", [kind.wrap, person.wrap, description.wrap, src.wrap], () => ({ add_links: [{ edge_type: kind.el.value, other: person.value(), description: description.el.value.trim() || null }], cite: src.value() }));
}

export function removeRelationship(p: ProfileView, relation: ProfileView["relationships"][number]): void {
  detailDialog(p, "Remove relationship", [h("p", { class: "pl-md" }, `${clean(relation.label, 80)} ${clean(relation.other_name, 100)}`)], () => ({ remove_links: [{ edge_type: relation.edge_type, other: relation.other_uuid }] }));
}
