// Typed calls to the Rust side. Each function is one command allowed in
// src-tauri/capabilities/main-window.json; the shapes mirror the Rust view structs.

import { invoke } from "@tauri-apps/api/core";

export type ErrorKind = "unlock" | "handoff_open" | "vault_missing" | "conflict" | "refused" | "state" | "error";

export class AppError extends Error {
  constructor(
    readonly kind: ErrorKind,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (e) {
    if (e && typeof e === "object" && "kind" in e && "message" in e) {
      const err = e as { kind: ErrorKind; message: string };
      throw new AppError(err.kind, String(err.message));
    }
    throw new AppError("error", typeof e === "string" ? e : "Something went wrong.");
  }
}

// ------------------------------------------------------------------ vaults

export interface VaultEntry {
  label: string;
  path: string;
  is_default: boolean;
  files_present: boolean;
  is_open: boolean;
}

export interface VaultsView {
  entries: VaultEntry[];
  open: string | null;
}

export interface OpenView {
  label: string;
  name: string;
  people: number;
  notes: number;
  sources: number;
  change_sets: number;
  has_recovery_slot: boolean;
}

export interface PickedVault {
  file_name: string;
  folder_name: string;
}

export interface BackedUp {
  folder: string;
  synced_folder_warning: boolean;
}

export const vaults = {
  list: () => call<VaultsView>("vault_list"),
  chooseExisting: () => call<PickedVault | null>("vault_choose_existing"),
  add: (label: string, makeDefault: boolean) => call<VaultsView>("vault_add", { label, makeDefault }),
  setDefault: (label: string) => call<VaultsView>("vault_set_default", { label }),
  open: (label: string, passphrase: string) => call<OpenView>("vault_open", { label, passphrase }),
  lock: () => call<null>("vault_lock"),
  status: () => call<OpenView | null>("vault_status"),
  backup: () => call<BackedUp | null>("vault_backup"),
};

// ------------------------------------------------------------------ create

export interface CreateDefaults {
  location: string;
  recovery_folder: string;
}

export interface CreatedView {
  label: string;
  key: string | null;
  saved_file: string | null;
  saved_folder: string | null;
  synced_folder_warning: boolean;
  save_failed: boolean;
}

export const create = {
  defaults: () => call<CreateDefaults>("create_defaults"),
  chooseFolder: (which: "vault" | "recovery") => call<string | null>("create_choose_folder", { which }),
  vault: (name: string, passphrase: string, repeat: string, withRecovery: boolean) =>
    call<CreatedView>("create_vault", { name, passphrase, repeat, withRecovery }),
  confirmKey: (typed: string) => call<null>("create_confirm_key", { typed }),
  finish: () => call<null>("create_finish"),
};

// ------------------------------------------------------------------ merge

export type Outcome = "new" | "changed" | "same" | "purged_here" | "hidden_here";
export type PickName = "mine" | "theirs" | "both";

export interface Lookalike {
  name: string;
  reasons: string[];
}

export interface Addition {
  kind: string;
  label: string;
  value: string;
}

export interface Conflict {
  id: number;
  kind: string;
  label: string;
  mine: string;
  theirs: string;
  allows_both: boolean;
}

export interface PersonView {
  uuid: string;
  name: string;
  outcome: Outcome;
  can_merge: boolean;
  lookalikes: Lookalike[];
  additions: Addition[];
  conflicts: Conflict[];
}

export interface ProposalView {
  file_name: string;
  source_vault: string;
  file_hash_short: string;
  counts: { new: number; changed: number; same: number; purged_here: number; hidden_here: number };
  skipped: { other_records: number; invalid: number; relationships: number; notes: number; attachments: number };
  people: PersonView[];
}

export interface PlanView {
  sha256: string;
  totals: {
    people_new: number;
    people_changed: number;
    person_fields: number;
    aliases: number;
    fields: number;
    tags: number;
    notes: number;
    relationships: number;
    attachments: number;
    replaced: number;
  };
  people: { uuid: string; name: string; created: boolean; lines: string[] }[];
  lookalikes: { person: string; looks_like: string; reasons: string[] }[];
}

export interface Selection {
  accepted: string[];
  picks: { person: string; conflict: number; pick: PickName }[];
}

export interface MergeDone {
  people_created: number;
  people_updated: number;
  changed: boolean;
}

export const merge = {
  chooseFile: () => call<string | null>("merge_choose_file"),
  chooseBundle:()=>call<ProposalView|null>("merge_choose_bundle"),
  open: (transfer: string) => call<ProposalView>("merge_open", { transfer }),
  review: (selection: Selection) => call<PlanView>("merge_review", { selection }),
  confirm: (planSha256: string) => call<MergeDone>("merge_confirm", { planSha256 }),
  cancel: () => call<null>("merge_cancel"),
};

// ------------------------------------------------------------------ share

export interface ShareView {
  vault_name: string;
  file_name: string;
  path: string;
  people: number;
  notes: number;
  sources: number;
  attachments: number;
  hidden_left_out: number;
  deleted_notes_left_out: number;
  person_fields_left_out: number;
  reset_scopes: number;
  unselected_left_out: number;
  synced_folder_warning: boolean;
}

export interface SharedView {
  words: string[];
  file_name: string;
  path: string;
  synced_folder_warning: boolean;
}

export const share = {
  chooseFile: (person?:string) => call<ShareView | null>("share_choose_file",{person:person??null}),
  create: () => call<SharedView>("share_create"),
  copyPhrase: () => call<{ clear_after_seconds: number }>("share_copy_phrase"),
  finish: () => call<null>("share_finish"),
};

export interface ExportPreview {file:string;path:string;people:number;aliases:number;fields:number;notes:number;relationships:number;sources:number;citations:number;}
export const structuredExport={
  review:(person:string,format:"json"|"toml")=>call<ExportPreview|null>("export_review",{person,format}),
  confirm:()=>call<null>("export_confirm"),
  cancel:()=>call<null>("export_cancel"),
};

// ------------------------------------------------------------------ people (reading)

export type ShowFilter = "active" | "recent" | "archived" | "deleted";
export type SortOrder = "name" | "updated";

export interface PersonRowView {
  uuid: string;
  name: string;
  status: string;
  tags: string[];
  updated_at_ms: number;
  subtitle: string | null;
  matched: string | null;
  snippet: string | null;
}

export interface CountsView {
  active: number;
  recent: number;
  archived: number;
  deleted: number;
  tags: { name: string; people: number }[];
}

export interface HistoryView {
  origin: string;
  action: string;
  summary: string;
  confirmed_at_ms: number;
}

export interface PeopleView {
  rows: PersonRowView[];
  truncated: boolean;
  searching: boolean;
}

export interface CiteView {
  source_id: string;
  source_title: string;
  source_kind: string;
  locator: string | null;
  source_notes: string | null;
  source_added_ms: number;
}

export interface FieldView {
  key: string;
  value_type: string;
  field_label: string;
  label: string | null;
  value: string;
  input_value: string;
  section: string | null;
  options: string[];
  ref_person: [string, string] | null;
  valid_from: string | null;
  valid_to: string | null;
  cites: CiteView[];
}

export interface NoteView {
  uuid: string;
  title: string | null;
  body: string;
  pinned: boolean;
  updated_at_ms: number;
  cites: CiteView[];
}

export interface ProfileView {
  uuid: string;
  short_id: string;
  display_name: string;
  given_name: string | null;
  middle_name: string | null;
  family_name: string | null;
  name_suffix: string | null;
  birth_date: string | null;
  death_date: string | null;
  summary: string | null;
  deleted: boolean;
  status: string;
  created_at_ms: number;
  updated_at_ms: number;
  tags: string[];
  aliases: {
    kind: string;
    value: string;
    platform: string | null;
    valid_from: string | null;
    valid_to: string | null;
    cites: CiteView[];
  }[];
  fields: FieldView[];
  field_defs: FieldType[];
  field_sections: string[];
  notes: NoteView[];
  relationships: {
    label: string;
    edge_type: string;
    other_uuid: string;
    other_name: string;
    other_kind: string;
    description: string | null;
    cites: CiteView[];
  }[];
  relationship_types: [string, string][];
  person_cites: { field: string; cite: CiteView }[];
}

export interface GraphNode {
  uuid: string;
  name: string;
  kind: string;
  status: string;
  depth: number;
}

export interface GraphEdge {
  uuid: string;
  from: string;
  to: string;
  label: string;
  inverse_label: string | null;
  symmetric: boolean;
  description: string | null;
  valid_from: string | null;
  valid_to: string | null;
  source_count: number;
}

export interface RelationshipGraph {
  root: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
}

export interface GraphReview { plan_sha256: string; subject: string; relationship: string; other: string; kind: string; creates_entity: boolean; removing: boolean; description: string | null; source_count: number; }
export const graphEdit = {
  find: (query: string) => call<GraphNode[]>("graph_find", { query }),
  linkReview: (request: {root: string; existing: string | null; kind: string; name: string; edge_type: string; description: string | null}) => call<GraphReview>("graph_link_review", { request }),
  unlinkReview: (root: string, edge: string) => call<GraphReview>("graph_unlink_review", { root, edge }),
  cancel: () => call<null>("graph_cancel"),
  confirm: (planSha256: string) => call<null>("graph_confirm", { planSha256 }),
};

export const people = {
  list: (query: string, tag: string, show: ShowFilter, sort: SortOrder) =>
    call<PeopleView>("people_list", { query: query || null, tag: tag || null, show, sort }),
  get: (uuid: string) => call<ProfileView>("person_get", { uuid }),
  counts: () => call<CountsView>("people_counts"),
  history: (uuid: string) => call<HistoryView[]>("person_history", { uuid }),
  graph: (uuid: string, depth: number) => call<RelationshipGraph>("relationship_graph", { uuid, depth }),
};

export interface AttachmentView {
  uuid: string;
  title: string;
  original_name: string;
  size: number;
  created_at: number;
}
export interface AttachmentReview {
  file: AttachmentView;
  removing: boolean;
  photo_metadata: boolean;
  photo_location: boolean;
  plan_sha256: string;
}
export interface AttachmentPreview {
  kind: "image" | "text" | "none";
  value: string;
  photo_metadata: boolean;
  photo_location: boolean;
}
export const attachments = {
  list: (person: string) => call<AttachmentView[]>("attachment_list", { person }),
  choose: (person: string, title: string) => call<AttachmentReview | null>("attachment_choose", { person, title: title || null }),
  pollDrop: (person: string) => call<AttachmentReview | null>("attachment_poll_drop", { person }),
  removeReview: (person: string, file: string) => call<AttachmentReview>("attachment_remove_review", { person, file }),
  cancel: () => call<null>("attachment_cancel"),
  preview: (person: string, file: string) => call<AttachmentPreview>("attachment_preview", { person, file }),
  saveCopy: (person: string, file: string, keepMetadata: boolean) => call<boolean>("attachment_save_copy", { person, file, keepMetadata }),
  confirm: (planSha256: string) => call<boolean>("attachment_confirm", { planSha256 }),
};

// ------------------------------------------------------------------ people (changing)

export interface EditRequest {
  person?: string | null;
  set?: { field: string; value: string }[];
  clear?: string[];
  add_fields?: { key: string; value: string; label?: string | null; valid_from?: string | null; valid_to?: string | null }[];
  define_fields?: FieldDefinition[];
  create_sections?: string[];
  add_links?: { edge_type: string; other: string; description?: string | null }[];
  remove_links?: { edge_type: string; other: string }[];
  remove_fields?: { key: string; value: string; label?: string | null }[];
  add_aliases?: { kind: string; value: string; platform?: string | null; valid_from?: string | null; valid_to?: string | null }[];
  remove_aliases?: { kind: string; value: string; platform?: string | null }[];
  add_tags?: string[];
  remove_tags?: string[];
  add_notes?: { title: string | null; body: string; pinned: boolean }[];
  remove_notes?: string[];
  status?: "active" | "archived" | null;
  cite?: { kind: string; title: string; locator: string | null } | null;
}

export interface ReviewChange {
  kind: "changed" | "added" | "removed";
  label: string;
  before: string | null;
  after: string | null;
}

export interface ReviewView {
  sha256: string;
  person_name: string;
  is_new: boolean;
  changes: ReviewChange[];
  source: { title: string } | null;
  duplicates: string[];
  warnings: string[];
  problems: { path: string; message: string }[];
}

export interface FieldType {
  key: string;
  label: string;
  value_type: string;
  section: string | null;
  options: string[];
  scope: string;
  scope_tag: string | null;
  scope_person: string | null;
}

export interface FieldDefinition {
  label: string;
  value_type: string;
  section: string | null;
  options: string[];
  scope: string;
  scope_tag: string | null;
  value: string | null;
}

export const edits = {
  review: (edit: EditRequest) => call<ReviewView>("edit_review", { edit }),
  cancel: () => call<null>("edit_cancel"),
  confirm: (planSha256: string) => call<{ person: string; changed: boolean }>("edit_confirm", { planSha256 }),
  fieldTypes: () => call<FieldType[]>("field_types"),
};
