-- ProxyDossier schema v2 — 0002_search.sql : FTS5 full-text + trigram substring indexes.
--
-- One FTS5 index across entities, aliases, custom fields and notes, with a DETERMINISTIC rowid
--   rowid = (source_row_id << 3) | kind_code
-- so every trigger delete is an O(log n) rowid lookup (filtering on an UNINDEXED column would
-- be a full scan). kind codes: 1 = entity · 2 = alias · 3 = field · 4 = note.
-- Soft-deleted entities are excluded at query time by joining entities.deleted_at IS NULL,
-- so child rows need no extra trigger work on soft delete.
-- Requires SQLite >= 3.44 (concat_ws); bundled SQLCipher 4.21.0 ships SQLite 3.54.1.

CREATE VIRTUAL TABLE search_fts USING fts5(
  title, body,
  entity_id UNINDEXED, kind UNINDEXED,
  tokenize = 'unicode61 remove_diacritics 2',
  prefix   = '2 3'
);

-- Substring index for handles, emails and phone fragments ("jqex", "555-01").
CREATE VIRTUAL TABLE search_trgm USING fts5(
  value, entity_id UNINDEXED, kind UNINDEXED,
  tokenize = 'trigram'
);

-- ---------------------------------------------------------------- entities (kind 1)
-- Body = person name parts (if any) + summary. Rebuilt from entities ⟕ person_details so that
-- both tables' triggers produce the same document.
CREATE TRIGGER entities_fts_ai AFTER INSERT ON entities BEGIN
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  SELECT (e.id << 3) | 1, e.display_name,
         concat_ws(' ', d.given_name, d.middle_name, d.family_name, d.name_suffix, e.summary),
         e.id, 'entity'
  FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id
  WHERE e.id = new.id AND e.deleted_at IS NULL;
END;
CREATE TRIGGER entities_fts_au AFTER UPDATE ON entities BEGIN
  DELETE FROM search_fts WHERE rowid = (old.id << 3) | 1;
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  SELECT (e.id << 3) | 1, e.display_name,
         concat_ws(' ', d.given_name, d.middle_name, d.family_name, d.name_suffix, e.summary),
         e.id, 'entity'
  FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id
  WHERE e.id = new.id AND e.deleted_at IS NULL;
END;
CREATE TRIGGER entities_fts_ad AFTER DELETE ON entities BEGIN
  DELETE FROM search_fts WHERE rowid = (old.id << 3) | 1;
END;

CREATE TRIGGER person_details_fts_ai AFTER INSERT ON person_details BEGIN
  DELETE FROM search_fts WHERE rowid = (new.entity_id << 3) | 1;
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  SELECT (e.id << 3) | 1, e.display_name,
         concat_ws(' ', d.given_name, d.middle_name, d.family_name, d.name_suffix, e.summary),
         e.id, 'entity'
  FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id
  WHERE e.id = new.entity_id AND e.deleted_at IS NULL;
END;
CREATE TRIGGER person_details_fts_au AFTER UPDATE ON person_details BEGIN
  DELETE FROM search_fts WHERE rowid = (old.entity_id << 3) | 1;
  DELETE FROM search_fts WHERE rowid = (new.entity_id << 3) | 1;
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  SELECT (e.id << 3) | 1, e.display_name,
         concat_ws(' ', d.given_name, d.middle_name, d.family_name, d.name_suffix, e.summary),
         e.id, 'entity'
  FROM entities e LEFT JOIN person_details d ON d.entity_id = e.id
  WHERE e.id IN (old.entity_id, new.entity_id) AND e.deleted_at IS NULL;
END;
CREATE TRIGGER person_details_fts_ad AFTER DELETE ON person_details BEGIN
  DELETE FROM search_fts WHERE rowid = (old.entity_id << 3) | 1;
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  SELECT (e.id << 3) | 1, e.display_name, e.summary, e.id, 'entity'
  FROM entities e
  WHERE e.id = old.entity_id AND e.deleted_at IS NULL;   -- no row if the entity itself is gone
END;

-- ---------------------------------------------------------------- aliases (kind 2) → both indexes
CREATE TRIGGER aliases_fts_ai AFTER INSERT ON aliases BEGIN
  INSERT INTO search_fts (rowid, title, body, entity_id, kind)
  VALUES ((new.id << 3) | 2, new.value, coalesce(new.platform, ''), new.entity_id, 'alias');
  INSERT INTO search_trgm(rowid, value, entity_id, kind)
  VALUES ((new.id << 3) | 2, new.value, new.entity_id, 'alias');
END;
CREATE TRIGGER aliases_fts_au AFTER UPDATE ON aliases BEGIN
  DELETE FROM search_fts  WHERE rowid = (old.id << 3) | 2;
  DELETE FROM search_trgm WHERE rowid = (old.id << 3) | 2;
  INSERT INTO search_fts (rowid, title, body, entity_id, kind)
  VALUES ((new.id << 3) | 2, new.value, coalesce(new.platform, ''), new.entity_id, 'alias');
  INSERT INTO search_trgm(rowid, value, entity_id, kind)
  VALUES ((new.id << 3) | 2, new.value, new.entity_id, 'alias');
END;
CREATE TRIGGER aliases_fts_ad AFTER DELETE ON aliases BEGIN
  DELETE FROM search_fts  WHERE rowid = (old.id << 3) | 2;
  DELETE FROM search_trgm WHERE rowid = (old.id << 3) | 2;
END;

-- ---------------------------------------------------------------- custom_fields (kind 3) → both indexes
-- Gated on field_defs.searchable. Title = field label, body = value.
CREATE TRIGGER custom_fields_fts_ai AFTER INSERT ON custom_fields
WHEN (SELECT searchable FROM field_defs WHERE key = new.field_key) = 1 BEGIN
  INSERT INTO search_fts (rowid, title, body, entity_id, kind)
  SELECT (new.id << 3) | 3, f.label, new.value, new.entity_id, 'field'
  FROM field_defs f WHERE f.key = new.field_key;
  INSERT INTO search_trgm(rowid, value, entity_id, kind)
  VALUES ((new.id << 3) | 3, new.value, new.entity_id, 'field');
END;
CREATE TRIGGER custom_fields_fts_au AFTER UPDATE ON custom_fields BEGIN
  DELETE FROM search_fts  WHERE rowid = (old.id << 3) | 3;
  DELETE FROM search_trgm WHERE rowid = (old.id << 3) | 3;
  INSERT INTO search_fts (rowid, title, body, entity_id, kind)
  SELECT (new.id << 3) | 3, f.label, new.value, new.entity_id, 'field'
  FROM field_defs f WHERE f.key = new.field_key AND f.searchable = 1;
  INSERT INTO search_trgm(rowid, value, entity_id, kind)
  SELECT (new.id << 3) | 3, new.value, new.entity_id, 'field'
  FROM field_defs f WHERE f.key = new.field_key AND f.searchable = 1;
END;
CREATE TRIGGER custom_fields_fts_ad AFTER DELETE ON custom_fields BEGIN
  DELETE FROM search_fts  WHERE rowid = (old.id << 3) | 3;
  DELETE FROM search_trgm WHERE rowid = (old.id << 3) | 3;
END;

-- ---------------------------------------------------------------- notes (kind 4)
CREATE TRIGGER notes_fts_ai AFTER INSERT ON notes WHEN new.deleted_at IS NULL BEGIN
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  VALUES ((new.id << 3) | 4, coalesce(new.title, ''), new.body_md, new.entity_id, 'note');
END;
CREATE TRIGGER notes_fts_au AFTER UPDATE ON notes BEGIN
  DELETE FROM search_fts WHERE rowid = (old.id << 3) | 4;
  INSERT INTO search_fts(rowid, title, body, entity_id, kind)
  SELECT (new.id << 3) | 4, coalesce(new.title, ''), new.body_md, new.entity_id, 'note'
  WHERE new.deleted_at IS NULL;
END;
CREATE TRIGGER notes_fts_ad AFTER DELETE ON notes BEGIN
  DELETE FROM search_fts WHERE rowid = (old.id << 3) | 4;
END;

-- Query pattern (core/search.rs). User input is tokenized and every token double-quoted before
-- MATCH (prevents FTS syntax errors / injection); --raw passes FTS5 syntax through.
--   SELECT e.uuid, e.kind, e.display_name, f.kind AS hit_kind,
--          snippet(search_fts, 1, '[', ']', '…', 12) AS hit,
--          bm25(search_fts, 10.0, 1.0)               AS score
--   FROM search_fts f
--   JOIN entities e ON e.id = f.entity_id AND e.deleted_at IS NULL
--   WHERE search_fts MATCH ?1
--   ORDER BY score LIMIT ?2;
