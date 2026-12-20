-- ProxyDossier schema v1 — 0001_init.sql
--
-- Runs inside one transaction, after Connection::key() and the per-connection PRAGMAs.
-- Init-only PRAGMAs (auto_vacuum, journal_mode, application_id) are set by db/migrate.rs
-- BEFORE this file runs, because auto_vacuum must precede the first CREATE TABLE.
--
-- Conventions: STRICT tables · id INTEGER PRIMARY KEY for joins/FTS rowids · uuid TEXT UNIQUE
-- (v7) as the stable external id · timestamps INTEGER Unix ms UTC set by core · partial dates
-- TEXT 'YYYY' | 'YYYY-MM' | 'YYYY-MM-DD' (core does full calendar validation; the CHECKs are
-- a backstop) · soft delete via deleted_at · optimistic concurrency via rev.

-- ============================================================================ entities
-- One row per graph node. The person CLI operates on kind='person'.
CREATE TABLE entities (
  id           INTEGER PRIMARY KEY,
  uuid         TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
  kind         TEXT    NOT NULL CHECK (kind IN ('person','organization','place','account')),
  display_name TEXT    NOT NULL CHECK (length(trim(display_name)) > 0),
  sort_key     TEXT    NOT NULL,                       -- NFKC + lowercase, maintained by core
  summary      TEXT,
  status       TEXT    NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
  rev          INTEGER NOT NULL DEFAULT 1 CHECK (rev >= 1),
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  deleted_at   INTEGER
) STRICT;
CREATE INDEX entities_kind_sort ON entities(kind, sort_key) WHERE deleted_at IS NULL;

-- An entity never changes kind; re-typing = new entity + merge.
CREATE TRIGGER entities_kind_immutable BEFORE UPDATE OF kind ON entities
WHEN new.kind IS NOT old.kind BEGIN
  SELECT RAISE(ABORT, 'entities.kind is immutable');
END;

-- ============================================================================ person_details
-- 1:1 with entities where kind='person'. Only columns the engine needs typed.
CREATE TABLE person_details (
  entity_id   INTEGER PRIMARY KEY REFERENCES entities(id) ON DELETE CASCADE,
  given_name  TEXT,
  middle_name TEXT,
  family_name TEXT,
  name_suffix TEXT,
  birth_date  TEXT CHECK (birth_date IS NULL
                 OR birth_date GLOB '[0-9][0-9][0-9][0-9]'
                 OR birth_date GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]'
                 OR birth_date GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]'),
  death_date  TEXT CHECK (death_date IS NULL
                 OR death_date GLOB '[0-9][0-9][0-9][0-9]'
                 OR death_date GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]'
                 OR death_date GLOB '[0-9][0-9][0-9][0-9]-[01][0-9]-[0-3][0-9]')
) STRICT;

CREATE TRIGGER person_details_kind_ins BEFORE INSERT ON person_details
WHEN (SELECT kind FROM entities WHERE id = new.entity_id) IS NOT 'person' BEGIN
  SELECT RAISE(ABORT, 'person_details requires an entity of kind person');
END;
CREATE TRIGGER person_details_kind_upd BEFORE UPDATE OF entity_id ON person_details
WHEN (SELECT kind FROM entities WHERE id = new.entity_id) IS NOT 'person' BEGIN
  SELECT RAISE(ABORT, 'person_details requires an entity of kind person');
END;

-- ============================================================================ aliases
CREATE TABLE aliases (
  id         INTEGER PRIMARY KEY,
  entity_id  INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  kind       TEXT    NOT NULL CHECK (kind IN ('aka','legal','maiden','nickname','handle','transliteration','other')),
  value      TEXT    NOT NULL CHECK (length(trim(value)) > 0),
  norm_value TEXT    NOT NULL,
  platform   TEXT,                                     -- for kind='handle'
  valid_from TEXT,
  valid_to   TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE (entity_id, kind, norm_value)
) STRICT;
CREATE INDEX aliases_norm   ON aliases(norm_value);
CREATE INDEX aliases_entity ON aliases(entity_id);

-- ============================================================================ custom fields
-- Typed registry + values. Everything not in person_details lives here.
CREATE TABLE field_defs (
  key        TEXT PRIMARY KEY CHECK (key GLOB '[a-z]*' AND key NOT GLOB '*[^a-z0-9_.]*'),
  label      TEXT    NOT NULL,
  value_type TEXT    NOT NULL CHECK (value_type IN ('text','date','number','bool','url','email','phone','json')),
  multi      INTEGER NOT NULL DEFAULT 1 CHECK (multi IN (0,1)),
  searchable INTEGER NOT NULL DEFAULT 1 CHECK (searchable IN (0,1))
) STRICT;

CREATE TABLE custom_fields (
  id         INTEGER PRIMARY KEY,
  entity_id  INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  field_key  TEXT    NOT NULL REFERENCES field_defs(key) ON UPDATE CASCADE,
  value      TEXT    NOT NULL,
  norm_value TEXT    NOT NULL,
  label      TEXT,                                     -- 'work', 'home', …
  valid_from TEXT,
  valid_to   TEXT,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (entity_id, field_key, norm_value)
) STRICT;
CREATE INDEX custom_fields_lookup ON custom_fields(field_key, norm_value);
CREATE INDEX custom_fields_entity ON custom_fields(entity_id);
-- multi=0 and value_type validation are enforced in core/plan/validate.rs.

-- ============================================================================ tags
CREATE TABLE tags (
  id         INTEGER PRIMARY KEY,
  name       TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (name NOT GLOB '*[^A-Za-z0-9_./-]*' AND length(name) > 0),
  color      TEXT CHECK (color IS NULL OR color GLOB '#[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]'),
  created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE entity_tags (
  entity_id  INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  tag_id     INTEGER NOT NULL REFERENCES tags(id)     ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (entity_id, tag_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX entity_tags_tag ON entity_tags(tag_id);

-- ============================================================================ notes
CREATE TABLE notes (
  id         INTEGER PRIMARY KEY,
  uuid       TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
  entity_id  INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  title      TEXT,
  body_md    TEXT    NOT NULL,
  pinned     INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1)),
  rev        INTEGER NOT NULL DEFAULT 1 CHECK (rev >= 1),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  deleted_at INTEGER
) STRICT;
CREATE INDEX notes_entity ON notes(entity_id, updated_at DESC) WHERE deleted_at IS NULL;

-- ============================================================================ edges (graph)
CREATE TABLE edge_types (
  key         TEXT PRIMARY KEY CHECK (key GLOB '[a-z]*' AND key NOT GLOB '*[^a-z0-9_]*'),
  label       TEXT    NOT NULL,
  inverse_key TEXT REFERENCES edge_types(key) DEFERRABLE INITIALLY DEFERRED,
  symmetric   INTEGER NOT NULL CHECK (symmetric IN (0,1)),
  CHECK (symmetric = 0 OR inverse_key IS NULL OR inverse_key = key)
) STRICT;

CREATE TABLE edges (
  id             INTEGER PRIMARY KEY,
  uuid           TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
  from_entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  to_entity_id   INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  edge_type      TEXT    NOT NULL REFERENCES edge_types(key),
  valid_from     TEXT,
  valid_to       TEXT,
  weight         REAL CHECK (weight IS NULL OR weight BETWEEN 0 AND 1),
  description    TEXT,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  CHECK (from_entity_id <> to_entity_id),
  UNIQUE (from_entity_id, to_entity_id, edge_type)
) STRICT;
CREATE INDEX edges_to ON edges(to_entity_id);
-- One row per edge. Symmetric types are canonicalized by core (from_id < to_id); the inverse
-- label is derived on read. Relationship traversal uses a recursive CTE over this table.

-- ============================================================================ provenance
-- Admiralty / NATO AJP-2.1: source reliability A–F here, information credibility 1–6 on
-- each citation. Rendered together as e.g. "B2".
CREATE TABLE sources (
  id             INTEGER PRIMARY KEY,
  uuid           TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
  kind           TEXT    NOT NULL CHECK (kind IN ('url','document','record','interview','observation','other')),
  title          TEXT    NOT NULL,
  uri            TEXT,                                 -- URL or file: reference (external reference)
  content_sha256 TEXT CHECK (content_sha256 IS NULL OR (length(content_sha256) = 64 AND content_sha256 NOT GLOB '*[^0-9a-f]*')),
  author         TEXT,
  published_on   TEXT,                                 -- partial ISO date
  retrieved_at   INTEGER,
  reliability    TEXT    NOT NULL DEFAULT 'F' CHECK (reliability IN ('A','B','C','D','E','F')),
  notes          TEXT,
  created_at     INTEGER NOT NULL
) STRICT;
CREATE INDEX sources_uri  ON sources(uri)            WHERE uri IS NOT NULL;
CREATE INDEX sources_hash ON sources(content_sha256) WHERE content_sha256 IS NOT NULL;

-- A citation links ONE source to exactly ONE fact; FKs stay enforceable (no polymorphic id).
CREATE TABLE citations (
  id              INTEGER PRIMARY KEY,
  source_id       INTEGER NOT NULL REFERENCES sources(id) ON DELETE RESTRICT,   -- can't delete a cited source
  entity_id       INTEGER REFERENCES entities(id)      ON DELETE CASCADE,
  entity_field    TEXT CHECK (entity_field IN ('display_name','summary',
                                               'given_name','middle_name','family_name','name_suffix',
                                               'birth_date','death_date')),
  alias_id        INTEGER REFERENCES aliases(id)       ON DELETE CASCADE,
  custom_field_id INTEGER REFERENCES custom_fields(id) ON DELETE CASCADE,
  note_id         INTEGER REFERENCES notes(id)         ON DELETE CASCADE,
  edge_id         INTEGER REFERENCES edges(id)         ON DELETE CASCADE,
  credibility     TEXT NOT NULL DEFAULT 'cannot_judge'
                  CHECK (credibility IN ('confirmed','probable','possible','doubtful','improbable','cannot_judge')),
                  -- 1 confirmed · 2 probable · 3 possible · 4 doubtful · 5 improbable · 6 cannot_judge
  locator         TEXT,                                -- page / timestamp / selector
  excerpt         TEXT,
  created_at      INTEGER NOT NULL,
  CHECK ((entity_id IS NOT NULL) + (alias_id IS NOT NULL) + (custom_field_id IS NOT NULL)
       + (note_id IS NOT NULL) + (edge_id IS NOT NULL) = 1),
  CHECK ((entity_id IS NULL) = (entity_field IS NULL))
) STRICT;
CREATE INDEX citations_source ON citations(source_id);
CREATE INDEX citations_entity ON citations(entity_id)       WHERE entity_id IS NOT NULL;
CREATE INDEX citations_alias  ON citations(alias_id)        WHERE alias_id IS NOT NULL;
CREATE INDEX citations_field  ON citations(custom_field_id) WHERE custom_field_id IS NOT NULL;
CREATE INDEX citations_note   ON citations(note_id)         WHERE note_id IS NOT NULL;
CREATE INDEX citations_edge   ON citations(edge_id)         WHERE edge_id IS NOT NULL;

-- ============================================================================ audit
-- Proof of confirmation. Append-only. The ONLY permitted mutation is redaction by --purge:
-- before_json/after_json → NULL with redacted_at set. Nothing is ever deleted.
CREATE TABLE change_sets (
  id           INTEGER PRIMARY KEY,
  uuid         TEXT    NOT NULL UNIQUE CHECK (length(uuid) = 36),
  origin       TEXT    NOT NULL CHECK (origin IN ('cli','gui','import','vault_import','migration')),
  action       TEXT    NOT NULL DEFAULT 'apply' CHECK (action IN ('apply','purge')),
  plan_sha256  TEXT    NOT NULL CHECK (length(plan_sha256) = 64),
  input_sha256 TEXT CHECK (input_sha256 IS NULL OR length(input_sha256) = 64),  -- import file hash
  summary      TEXT    NOT NULL,                       -- counts only, never values
  confirmed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE change_log (
  id            INTEGER PRIMARY KEY,
  change_set_id INTEGER NOT NULL REFERENCES change_sets(id) ON DELETE RESTRICT,
  op            TEXT    NOT NULL CHECK (op IN ('insert','update','delete','purge')),
  entity        TEXT    NOT NULL,                      -- table name
  entity_ref    TEXT    NOT NULL,                      -- uuid or table:id
  before_json   TEXT,
  after_json    TEXT,
  redacted_at   INTEGER,
  CHECK (op <> 'purge'         OR (before_json IS NULL AND after_json IS NULL)),  -- tombstone carries no values
  CHECK (redacted_at IS NULL   OR (before_json IS NULL AND after_json IS NULL))
) STRICT;
CREATE INDEX change_log_set ON change_log(change_set_id);
CREATE INDEX change_log_ref ON change_log(entity_ref);

CREATE TRIGGER change_sets_no_update BEFORE UPDATE ON change_sets BEGIN
  SELECT RAISE(ABORT, 'change_sets is append-only');
END;
CREATE TRIGGER change_sets_no_delete BEFORE DELETE ON change_sets BEGIN
  SELECT RAISE(ABORT, 'change_sets is append-only');
END;
CREATE TRIGGER change_log_no_delete BEFORE DELETE ON change_log BEGIN
  SELECT RAISE(ABORT, 'change_log is append-only');
END;
CREATE TRIGGER change_log_redact_only BEFORE UPDATE ON change_log
WHEN new.id            IS NOT old.id
  OR new.change_set_id IS NOT old.change_set_id
  OR new.op            IS NOT old.op
  OR new.entity        IS NOT old.entity
  OR new.entity_ref    IS NOT old.entity_ref
  OR old.redacted_at   IS NOT NULL
  OR new.redacted_at   IS NULL
  OR new.before_json   IS NOT NULL
  OR new.after_json    IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'change_log rows may only be redacted');
END;

-- ============================================================================ vault metadata
CREATE TABLE vault_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT, WITHOUT ROWID;
-- Schema version lives in PRAGMA user_version. vault_meta holds vault_uuid, vault_name,
-- created_at and the pd version that last migrated the file (written by core at init/migrate).

-- ============================================================================ seed data
INSERT INTO field_defs (key, label, value_type, multi, searchable) VALUES
  ('email',     'Email',     'email', 1, 1),
  ('phone',     'Phone',     'phone', 1, 1),
  ('url',       'Website',   'url',   1, 1),
  ('address',   'Address',   'text',  1, 1),
  ('city',      'City',      'text',  1, 1),
  ('region',    'Region',    'text',  1, 1),
  ('country',   'Country',   'text',  1, 1),
  ('employer',  'Employer',  'text',  1, 1),
  ('job_title', 'Job title', 'text',  1, 1),
  ('occupation','Occupation','text',  1, 1);

INSERT INTO edge_types (key, label, inverse_key, symmetric) VALUES
  ('parent',     'Parent of',      'child',     0),
  ('child',      'Child of',       'parent',    0),
  ('sibling',    'Sibling of',     'sibling',   1),
  ('spouse',     'Spouse of',      'spouse',    1),
  ('partner',    'Partner of',     'partner',   1),
  ('relative',   'Relative of',    'relative',  1),
  ('friend',     'Friend of',      'friend',    1),
  ('colleague',  'Colleague of',   'colleague', 1),
  ('associate',  'Associate of',   'associate', 1),
  ('employs',    'Employs',        'employed_by', 0),
  ('employed_by','Employed by',    'employs',   0),
  ('member_of',  'Member of',      'has_member', 0),
  ('has_member', 'Has member',     'member_of', 0),
  ('owns',       'Owns',           'owned_by',  0),
  ('owned_by',   'Owned by',       'owns',      0),
  ('located_in', 'Located in',     'contains',  0),
  ('contains',   'Contains',       'located_in', 0);
