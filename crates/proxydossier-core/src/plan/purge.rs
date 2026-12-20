//! Purge: erase one person and everything stored about them, redact the history rows
//! that mention them, and scrub what the database file keeps after a delete.
//!
//! The work runs as ONE `BEGIN IMMEDIATE` transaction: all of it happens or none of it does. The
//! typed-name confirmation is a terminal/GUI step that happens before a plan reaches this file.
//! Nothing here logs or returns a value from the person: only ids and counts.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use uuid::Uuid;

use super::apply::{ApplyCounts, ApplyOutcome};
use super::model::{Op, PlanBody, Target};
use crate::error::{CoreError, Result};
use crate::vault::Vault;

/// Citations that belong to the person (`?2` = entity id): on the person, on their aliases, fields
/// and notes, and on every relationship they are part of; then the sources that only those
/// citations use (so erasing the person leaves no orphaned source about them behind).
const CTES: &str = "owned(id, source_id) AS (
    SELECT id, source_id FROM citations WHERE entity_id = ?2
    UNION SELECT c.id, c.source_id FROM citations c JOIN aliases a ON a.id = c.alias_id WHERE a.entity_id = ?2
    UNION SELECT c.id, c.source_id FROM citations c JOIN custom_fields f ON f.id = c.custom_field_id WHERE f.entity_id = ?2 OR f.ref_entity_id = ?2
    UNION SELECT c.id, c.source_id FROM citations c JOIN notes n ON n.id = c.note_id WHERE n.entity_id = ?2
    UNION SELECT c.id, c.source_id FROM citations c JOIN edges e ON e.id = c.edge_id WHERE e.from_entity_id = ?2 OR e.to_entity_id = ?2
), orphans(id) AS (
    SELECT s.id FROM sources s
    WHERE (s.id IN (SELECT source_id FROM owned) OR s.id IN (SELECT source_id FROM attachments WHERE entity_id=?2))
      AND NOT EXISTS (SELECT 1 FROM citations c WHERE c.source_id = s.id AND c.id NOT IN (SELECT id FROM owned))
      AND NOT EXISTS (SELECT 1 FROM attachments a WHERE a.source_id=s.id AND a.entity_id<>?2)
)";

/// Which audit-log rows a purge of person `?1` (uuid) / `?2` (entity id) redacts:
/// the person's own rows, rows about their children (by reference or by the person id stored in
/// the row), other people's relationship rows that name them, rows about sources that go with
/// them, and (for rows written before person ids were stored) every row of a change set that was
/// about them. Rows already redacted and purge tombstones are left alone.
const REDACT_WHERE: &str = "change_log.redacted_at IS NULL AND change_log.op <> 'purge' AND (
       (entity = 'entities' AND entity_ref = ?1)
    OR entity_ref IN (SELECT 'aliases:' || id FROM aliases WHERE entity_id = ?2)
    OR entity_ref IN (SELECT 'custom_fields:' || id FROM custom_fields WHERE entity_id = ?2 OR ref_entity_id = ?2)
    OR (entity = 'custom_fields' AND (json_extract(before_json, '$.ref_person') = ?1 OR json_extract(after_json, '$.ref_person') = ?1))
    OR (entity = 'field_defs' AND json_extract(after_json, '$.scope_person') = ?1)
    OR entity_ref IN (SELECT uuid FROM notes WHERE entity_id = ?2)
    OR entity_ref IN (SELECT uuid FROM edges WHERE from_entity_id = ?2 OR to_entity_id = ?2)
    OR entity_ref IN (SELECT 'citations:' || id FROM owned)
    OR (entity = 'entity_tags' AND substr(entity_ref, 1, length('entity_tags:' || ?2 || ':')) = 'entity_tags:' || ?2 || ':')
    OR json_extract(before_json, '$.person') = ?1
    OR json_extract(after_json,  '$.person') = ?1
    OR (entity = 'edges' AND (json_extract(before_json, '$.other') = ?1 OR json_extract(after_json, '$.other') = ?1))
    OR (entity = 'sources' AND entity_ref IN (SELECT uuid FROM sources WHERE id IN (SELECT id FROM orphans)))
    OR (entity <> 'sources'
        AND json_extract(before_json, '$.person') IS NULL AND json_extract(after_json, '$.person') IS NULL
        AND change_set_id IN (SELECT change_set_id FROM change_log WHERE entity = 'entities' AND entity_ref = ?1))
)";

/// What a purge would erase right now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct PurgeCounts {
    pub aliases: u32,
    pub fields: u32,
    pub person_refs: u32,
    pub notes: u32,
    pub relationships: u32,
    pub citations: u32,
    pub sources: u32,
    pub tags: u32,
    pub history: u32,
    pub attachments: u32,
}

fn n(conn: &Connection, sql: &str, p: impl rusqlite::Params) -> Result<u32> {
    let v: i64 = conn.query_row(sql, p, |r| r.get(0))?;
    Ok(u32::try_from(v).unwrap_or(u32::MAX))
}

/// Count what purging person `eid` (uuid text `uuid`) would erase. Read-only.
pub(super) fn counts(conn: &Connection, eid: i64, uuid: &str) -> Result<PurgeCounts> {
    Ok(PurgeCounts {
        attachments: n(
            conn,
            "SELECT count(*) FROM attachments WHERE entity_id=?1",
            [eid],
        )?,
        aliases: n(
            conn,
            "SELECT count(*) FROM aliases WHERE entity_id = ?1",
            [eid],
        )?,
        fields: n(
            conn,
            "SELECT count(*) FROM custom_fields WHERE entity_id = ?1",
            [eid],
        )?,
        person_refs: n(
            conn,
            "SELECT count(*) FROM custom_fields WHERE ref_entity_id = ?1 AND entity_id <> ?1",
            [eid],
        )?,
        notes: n(
            conn,
            "SELECT count(*) FROM notes WHERE entity_id = ?1",
            [eid],
        )?,
        relationships: n(
            conn,
            "SELECT count(*) FROM edges WHERE from_entity_id = ?1 OR to_entity_id = ?1",
            [eid],
        )?,
        citations: n(
            conn,
            &format!("WITH {CTES} SELECT count(*) FROM owned"),
            params![uuid, eid],
        )?,
        sources: n(
            conn,
            &format!("WITH {CTES} SELECT count(*) FROM orphans"),
            params![uuid, eid],
        )?,
        tags: n(
            conn,
            "SELECT count(*) FROM tags t \
             WHERE EXISTS (SELECT 1 FROM entity_tags e WHERE e.tag_id = t.id AND e.entity_id = ?1) \
               AND NOT EXISTS (SELECT 1 FROM entity_tags e WHERE e.tag_id = t.id AND e.entity_id <> ?1)",
            [eid],
        )?,
        history: n(
            conn,
            &format!("WITH {CTES} SELECT count(*) FROM change_log WHERE {REDACT_WHERE}"),
            params![uuid, eid],
        )?,
    })
}

impl Vault {
    /// Find one person to purge from an id: a live person first, then a hidden (soft-deleted) one.
    pub fn resolve_person_for_purge(&self, text: &str) -> Result<Uuid> {
        match self.resolve_person(text) {
            Err(CoreError::InvalidQuery(m)) if m.starts_with("no person") => {
                self.resolve_deleted_person(text)
            }
            other => other,
        }
    }

    pub(super) fn apply_purge(
        &self,
        plan_sha: &str,
        body: PlanBody,
        now: i64,
    ) -> Result<ApplyOutcome> {
        let (uuid, eid, expected_rev, deleted) = match (&body.target, body.ops.as_slice()) {
            (
                Target::Merge {
                    uuid,
                    entity_id,
                    expected_rev,
                    deleted,
                    ..
                },
                [Op::PersonPurge { .. }],
            ) => (*uuid, *entity_id, *expected_rev, *deleted),
            _ => return Err(CoreError::Conflict("the plan is malformed")),
        };
        let conn = self.conn();
        let uuid_s = uuid.hyphenated().to_string();
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;

        // the person must still be exactly as the plan saw them
        let row: Option<(i64, bool)> = tx
            .query_row(
                "SELECT rev, deleted_at IS NOT NULL FROM entities WHERE id = ?1 AND uuid = ?2 AND kind = 'person'",
                params![eid, uuid_s],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((rev, gone)) if rev == expected_rev && gone == deleted => {}
            _ => {
                return Err(CoreError::Conflict(
                    "the person was changed or removed after the plan was made",
                ));
            }
        }

        // Count first (the plan's counts may be stale), and note who else loses a relationship.
        let c = counts(&tx, eid, &uuid_s)?;
        let attachment_names = crate::vault::attachments::disk_names(&tx, Some(eid))?;
        let others: Vec<(i64, String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT DISTINCT o.id, o.uuid, o.rev FROM edges ed \
                 JOIN entities o ON o.id = CASE WHEN ed.from_entity_id = ?1 THEN ed.to_entity_id ELSE ed.from_entity_id END \
                 WHERE (ed.from_entity_id = ?1 OR ed.to_entity_id = ?1) AND o.id <> ?1
                 UNION SELECT e.id, e.uuid, e.rev FROM entities e JOIN custom_fields f ON f.entity_id = e.id WHERE f.ref_entity_id = ?1 AND e.id <> ?1",
            )?;
            let rows = stmt.query_map([eid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let orphan_ids: Vec<i64> = {
            let mut stmt = tx.prepare(&format!("WITH {CTES} SELECT id FROM orphans"))?;
            let rows = stmt.query_map(params![uuid_s, eid], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };

        // tags only this person used (a tag name such as a case number is itself a trace)
        let tag_ids: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT t.id FROM tags t \
                 WHERE EXISTS (SELECT 1 FROM entity_tags e WHERE e.tag_id = t.id AND e.entity_id = ?1) \
                   AND NOT EXISTS (SELECT 1 FROM entity_tags e WHERE e.tag_id = t.id AND e.entity_id <> ?1)",
            )?;
            let rows = stmt.query_map([eid], |r| r.get(0))?;
            rows.collect::<std::result::Result<_, _>>()?
        };

        // 1. redact the history first (it is found through rows that are about to disappear)
        let redacted = tx.execute(
            &format!(
                "WITH {CTES} UPDATE change_log SET before_json = NULL, after_json = NULL, redacted_at = ?3 WHERE {REDACT_WHERE}"
            ),
            params![uuid_s, eid, now],
        )?;

        // 2. make the search indexes drop entries for real, not just mark them deleted
        for t in ["search_fts", "search_trgm"] {
            tx.execute(
                &format!("INSERT INTO {t}({t}, rank) VALUES('secure-delete', 1)"),
                [],
            )?;
        }

        // 3. erase the person; foreign keys cascade to details, aliases, fields, tags, notes,
        //    relationships and their citations (and the delete triggers clean the search rows)
        tx.execute("DELETE FROM citations WHERE custom_field_id IN (SELECT id FROM custom_fields WHERE ref_entity_id = ?1)", [eid])?;
        let field_ids = {
            let mut stmt = tx.prepare("SELECT id FROM custom_fields WHERE ref_entity_id = ?1")?;
            stmt.query_map([eid], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for id in field_ids {
            tx.execute("UPDATE custom_fields SET ref_entity_id = NULL, value = '(removed person)', norm_value = ?1, updated_at = ?2 WHERE id = ?3", params![Uuid::now_v7().to_string(), now, id])?;
        }
        // A person-scoped definition may have been used elsewhere before the purge.
        // Keep those values while clearing the erased person's scope.
        tx.execute("UPDATE field_defs SET scope = 'all', scope_entity_id = NULL WHERE scope_entity_id = ?1 AND EXISTS (SELECT 1 FROM custom_fields f WHERE f.field_key = field_defs.key AND f.entity_id <> ?1)", [eid])?;
        let gone = tx.execute("DELETE FROM entities WHERE id = ?1", [eid])?;
        if gone != 1 {
            return Err(CoreError::Conflict(
                "the person was changed or removed after the plan was made",
            ));
        }
        let mut sources_erased = 0u32;
        for sid in &orphan_ids {
            sources_erased += u32::try_from(tx.execute(
                "DELETE FROM sources WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM citations WHERE source_id = ?1)",
                [sid],
            )?)
            .unwrap_or(0);
        }

        let mut tags_erased = 0u32;
        for tid in &tag_ids {
            tx.execute(
                "UPDATE field_defs SET scope = 'all', scope_tag_id = NULL WHERE scope_tag_id = ?1",
                [tid],
            )?;
            tags_erased += u32::try_from(tx.execute(
                "DELETE FROM tags WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM entity_tags WHERE tag_id = ?1)",
                [tid],
            )?)
            .unwrap_or(0);
        }

        // 4. belt and braces: no search row may still point at this entity id (ids can be reused)
        for t in ["search_fts", "search_trgm"] {
            tx.execute(&format!("DELETE FROM {t} WHERE entity_id = ?1"), [eid])?;
            let left: i64 = tx.query_row(
                &format!("SELECT count(*) FROM {t} WHERE entity_id = ?1"),
                [eid],
                |r| r.get(0),
            )?;
            if left != 0 {
                return Err(CoreError::Conflict(
                    "the search index could not be cleaned; nothing was changed",
                ));
            }
            tx.execute(&format!("INSERT INTO {t}({t}) VALUES('optimize')"), [])?;
            tx.execute(
                &format!("INSERT INTO {t}({t}, rank) VALUES('secure-delete', 0)"),
                [],
            )?;
        }

        // 5. people who were related to them now have one relationship fewer: bump their revision
        //    so any plan made against them before the purge is refused as stale
        let mut logs: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
        for (oid, ouuid, orev) in &others {
            tx.execute(
                "UPDATE entities SET rev = rev + 1, updated_at = ?1 WHERE id = ?2 AND rev = ?3",
                params![now, oid, orev],
            )?;
            logs.push((
                "update".into(),
                ouuid.clone(),
                Some(format!("{{\"rev\":{orev}}}")),
                Some(format!("{{\"rev\":{}}}", orev + 1)),
            ));
        }

        // 6. the audit trail: a purge change set, a tombstone with no values, counts only
        let counts_out = ApplyCounts {
            people_purged: 1,
            aliases_removed: c.aliases,
            fields_removed: c.fields,
            notes_removed: c.notes,
            links_removed: c.relationships,
            citations_removed: c.citations,
            sources_erased,
            tags_erased,
            history_redacted: u32::try_from(redacted).unwrap_or(u32::MAX),
            attachments_removed: c.attachments,
            ..ApplyCounts::default()
        };
        let summary = format!(
            "purged 1 person; {} aliases, {} fields, {} notes, {} relationships, {} citations, {} sources, {} tags erased; {} history rows redacted; {} person field links cleared; {} attachments erased",
            c.aliases,
            c.fields,
            c.notes,
            c.relationships,
            c.citations,
            sources_erased,
            tags_erased,
            counts_out.history_redacted,
            c.person_refs,
            c.attachments
        );
        let cs_uuid = Uuid::now_v7();
        tx.execute(
            "INSERT INTO change_sets(uuid, origin, action, plan_sha256, input_sha256, summary, confirmed_at) VALUES (?1,?2,'purge',?3,NULL,?4,?5)",
            params![cs_uuid.hyphenated().to_string(), body.origin, plan_sha, summary, now],
        )?;
        let cs_id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO change_log(change_set_id, op, entity, entity_ref, before_json, after_json) VALUES (?1,'purge','entities',?2,NULL,NULL)",
            params![cs_id, uuid_s],
        )?;
        for (op, reference, before, after) in &logs {
            tx.execute(
                "INSERT INTO change_log(change_set_id, op, entity, entity_ref, before_json, after_json) VALUES (?1,?2,'entities',?3,?4,?5)",
                params![cs_id, op, reference, before, after],
            )?;
        }
        tx.commit()?;
        let mut files_erased = true;
        for name in attachment_names {
            files_erased &=
                crate::vault::attachments::remove_file(&self.paths().attachments(), &name);
        }
        tracing::info!(change_set = %cs_uuid, "person purged");

        // 7. scrub the file: give freed pages back, then empty the write-ahead log. This cannot
        //    be part of the transaction. If another window has the vault open the log may not
        //    shrink; the caller is told.
        let scrubbed = conn.execute_batch("PRAGMA incremental_vacuum;").is_ok()
            && conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|busy| busy == 0)
                .unwrap_or(false);

        Ok(ApplyOutcome {
            change_set: Some(cs_uuid),
            person: uuid,
            counts: counts_out,
            scrubbed: Some(scrubbed && files_erased),
        })
    }
}
