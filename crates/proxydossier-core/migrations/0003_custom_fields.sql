-- ProxyDossier schema v3 — 0003_custom_fields.sql
-- Adds: named sections, dropdown (choice) and person field types, long text, and display scope
-- (all people / everyone with a tag / one person). Runs inside one transaction (db/migrate.rs).
--
-- field_defs.value_type has a CHECK, so the table is rebuilt. The 0002 search triggers name
-- field_defs in their bodies; the migration runner temporarily disables foreign keys and enables
-- legacy_alter_table, then checks foreign keys before committing and restores the settings.

-- ============================================================================ sections
CREATE TABLE field_sections (
  id         INTEGER PRIMARY KEY,
  name       TEXT    NOT NULL UNIQUE COLLATE NOCASE CHECK (length(trim(name)) BETWEEN 1 AND 64),
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
) STRICT;

-- ============================================================================ field_defs v3
CREATE TABLE field_defs_v3 (
  key             TEXT PRIMARY KEY CHECK (key GLOB '[a-z]*' AND key NOT GLOB '*[^a-z0-9_.]*'),
  label           TEXT    NOT NULL,
  value_type      TEXT    NOT NULL CHECK (value_type IN
                    ('text','long_text','date','number','bool','url','email','phone','json','choice','person')),
  multi           INTEGER NOT NULL DEFAULT 1 CHECK (multi IN (0,1)),
  searchable      INTEGER NOT NULL DEFAULT 1 CHECK (searchable IN (0,1)),
  section_id      INTEGER REFERENCES field_sections(id) ON DELETE SET NULL,
  options_json    TEXT CHECK (options_json IS NULL OR CASE WHEN json_valid(options_json)
                    THEN json_type(options_json) = 'array' AND json_array_length(options_json) BETWEEN 1 AND 50 ELSE 0 END),
  scope           TEXT    NOT NULL DEFAULT 'all' CHECK (scope IN ('all','tag','person')),
  scope_tag_id    INTEGER REFERENCES tags(id) ON DELETE CASCADE,
  scope_entity_id INTEGER REFERENCES entities(id) ON DELETE CASCADE,
  created_at      INTEGER,
  CHECK ((scope = 'tag') = (scope_tag_id IS NOT NULL)),
  CHECK ((scope = 'person') = (scope_entity_id IS NOT NULL)),
  CHECK ((value_type = 'choice') = (options_json IS NOT NULL))
) STRICT;

INSERT INTO field_defs_v3 (key, label, value_type, multi, searchable)
  SELECT key, label, value_type, multi, searchable FROM field_defs;

DROP TABLE field_defs;
ALTER TABLE field_defs_v3 RENAME TO field_defs;
CREATE INDEX field_defs_section ON field_defs(section_id);

-- ============================================================================ person values
-- A person-type value stores the other person's name in `value` (for search) and the link here.
-- Deleting (purging) that person clears the link; plan/purge.rs also redacts history.
ALTER TABLE custom_fields ADD COLUMN ref_entity_id INTEGER REFERENCES entities(id) ON DELETE SET NULL;
CREATE INDEX custom_fields_ref ON custom_fields(ref_entity_id) WHERE ref_entity_id IS NOT NULL;
