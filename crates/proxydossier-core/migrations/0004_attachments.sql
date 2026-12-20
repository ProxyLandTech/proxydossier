-- individually encrypted files and their encrypted registry.
-- transport is NULL in a live vault. Version 2 hand-offs embed the sealed payload here.
CREATE TABLE attachments (
  id INTEGER PRIMARY KEY,
  uuid TEXT NOT NULL UNIQUE CHECK (length(uuid) = 36),
  entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  source_id INTEGER NOT NULL REFERENCES sources(id) ON DELETE RESTRICT,
  original_name TEXT NOT NULL CHECK (length(original_name) BETWEEN 1 AND 255),
  size INTEGER NOT NULL CHECK (size BETWEEN 0 AND 33554432),
  sha256 BLOB NOT NULL CHECK (length(sha256) = 32),
  file_name TEXT NOT NULL UNIQUE CHECK (length(file_name) = 39 AND substr(file_name, 33) = '.pdblob' AND substr(file_name, 1, 32) NOT GLOB '*[^0-9a-f]*'),
  file_key BLOB NOT NULL CHECK (length(file_key) = 32),
  nonce BLOB NOT NULL CHECK (length(nonce) = 24),
  transport BLOB CHECK (transport IS NULL OR length(transport) = size + 16),
  created_at INTEGER NOT NULL
) STRICT;
CREATE INDEX attachments_entity ON attachments(entity_id);
CREATE INDEX attachments_source ON attachments(source_id);
