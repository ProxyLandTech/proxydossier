//! Bounded, read-only relationship traversal within one unlocked vault.

use std::collections::{HashMap, VecDeque};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::Vault;
use crate::plan::ConfirmToken;
use crate::plan::norm::norm_text;
use crate::{CoreError, Result};

const MAX_NODES: usize = 80;
const MAX_EDGES: usize = 240;
pub const MAX_GRAPH_DEPTH: u32 = 3;

#[derive(Debug, Serialize)]
pub struct GraphNode {
    pub uuid: Uuid,
    pub name: String,
    pub kind: String,
    pub status: String,
    pub depth: u32,
}

#[derive(Debug, Serialize)]
pub struct GraphEdge {
    pub uuid: Uuid,
    pub from: Uuid,
    pub to: Uuid,
    pub label: String,
    pub inverse_label: Option<String>,
    pub symmetric: bool,
    pub description: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub source_count: u32,
}

#[derive(Debug, Serialize)]
pub struct RelationshipGraph {
    pub root: Uuid,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub truncated: bool,
}

#[derive(Serialize)]
struct EntityRef {
    id: i64,
    uuid: Uuid,
    name: String,
    kind: String,
    rev: i64,
}

#[derive(Serialize)]
enum GraphChange {
    Link {
        other: EntityRef,
        create: bool,
        edge_type: String,
        symmetric: bool,
        description: Option<String>,
    },
    Unlink {
        other: EntityRef,
        edge: Uuid,
    },
}

#[derive(Serialize)]
pub struct GraphReview {
    pub plan_sha256: String,
    pub subject: String,
    pub relationship: String,
    pub other: String,
    pub kind: String,
    pub creates_entity: bool,
    pub removing: bool,
    pub description: Option<String>,
    pub source_count: u32,
}

pub struct GraphPlan {
    vault: Uuid,
    root: EntityRef,
    change: GraphChange,
    review: GraphReview,
}
pub struct ConfirmedGraph(GraphPlan);
impl GraphPlan {
    pub fn sha256(&self) -> &str {
        &self.review.plan_sha256
    }
    pub fn review(&self) -> &GraphReview {
        &self.review
    }
    pub fn confirm(self, token: ConfirmToken) -> Result<ConfirmedGraph> {
        if token.plan_sha256() != self.sha256() {
            return Err(CoreError::PlanMismatch);
        }
        Ok(ConfirmedGraph(self))
    }
}

fn entity(conn: &Connection, id: Uuid) -> Result<EntityRef> {
    conn.query_row(
        "SELECT id,display_name,kind,rev FROM entities WHERE uuid=?1 AND deleted_at IS NULL",
        [id.to_string()],
        |r| {
            Ok(EntityRef {
                id: r.get(0)?,
                uuid: id,
                name: r.get(1)?,
                kind: r.get(2)?,
                rev: r.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or(CoreError::InvalidQuery("no live entity has that id"))
}

fn link_exists(conn: &Connection, a: i64, b: i64, kind: &str) -> Result<bool> {
    Ok(conn.query_row("SELECT 1 FROM edges ed JOIN edge_types et ON et.key=ed.edge_type WHERE (ed.from_entity_id=?1 AND ed.to_entity_id=?2 AND ed.edge_type=?3) OR (ed.from_entity_id=?2 AND ed.to_entity_id=?1 AND (et.inverse_key=?3 OR (et.symmetric=1 AND ed.edge_type=?3)))",params![a,b,kind],|_|Ok(())).optional()?.is_some())
}

impl Vault {
    pub fn find_graph_entities(&self, query: &str) -> Result<Vec<GraphNode>> {
        let q = norm_text(query.trim());
        if q.chars().count() > 200 {
            return Err(CoreError::InvalidQuery("graph search is too long"));
        }
        let mut stmt=self.conn().prepare("SELECT uuid,display_name,kind,status FROM entities WHERE deleted_at IS NULL AND instr(sort_key,?1)>0 ORDER BY sort_key,id LIMIT 40")?;
        let mut rows = stmt.query([q])?;
        let mut result = Vec::new();
        while let Some(r) = rows.next()? {
            result.push(GraphNode {
                uuid: uuid(&r.get::<_, String>(0)?)?,
                name: r.get(1)?,
                kind: r.get(2)?,
                status: r.get(3)?,
                depth: 0,
            });
        }
        Ok(result)
    }

    /// A confirmed graph edit can link an existing entity or create and connect a new
    /// organization, place or account. People still use the normal profile editor.
    pub fn plan_graph_link(
        &self,
        root: Uuid,
        existing: Option<Uuid>,
        kind: &str,
        name: &str,
        edge_type: &str,
        description: Option<&str>,
    ) -> Result<GraphPlan> {
        let conn = self.conn();
        let root = entity(conn, root)?;
        let (label, symmetric): (String, bool) = conn
            .query_row(
                "SELECT label,symmetric FROM edge_types WHERE key=?1",
                [edge_type],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .ok_or(CoreError::InvalidQuery("unknown relationship type"))?;
        let (other, create) = if let Some(id) = existing {
            (entity(conn, id)?, false)
        } else {
            let name = name.trim();
            if !matches!(kind, "organization" | "place" | "account")
                || name.is_empty()
                || name.chars().count() > 200
                || name.chars().any(char::is_control)
            {
                return Err(CoreError::InvalidQuery(
                    "choose a type and a valid entity name",
                ));
            }
            (
                EntityRef {
                    id: 0,
                    uuid: Uuid::now_v7(),
                    name: name.into(),
                    kind: kind.into(),
                    rev: 0,
                },
                true,
            )
        };
        if root.uuid == other.uuid || (!create && link_exists(conn, root.id, other.id, edge_type)?)
        {
            return Err(CoreError::InvalidQuery(
                "this relationship already exists or points to itself",
            ));
        }
        let description = description.map(str::trim).filter(|s| !s.is_empty());
        if description.is_some_and(|s| s.chars().count() > 1000 || s.chars().any(char::is_control))
        {
            return Err(CoreError::InvalidQuery(
                "relationship description is too long or has invalid characters",
            ));
        }
        let review = GraphReview {
            plan_sha256: String::new(),
            subject: root.name.clone(),
            relationship: label,
            other: other.name.clone(),
            kind: other.kind.clone(),
            creates_entity: create,
            removing: false,
            description: description.map(str::to_owned),
            source_count: 0,
        };
        self.graph_plan(
            root,
            GraphChange::Link {
                other,
                create,
                edge_type: edge_type.into(),
                symmetric,
                description: description.map(str::to_owned),
            },
            review,
        )
    }

    pub fn plan_graph_unlink(&self, root: Uuid, edge: Uuid) -> Result<GraphPlan> {
        let root = entity(self.conn(), root)?;
        let (other,label,description,source_count):(String,String,Option<String>,u32)=self.conn().query_row("SELECT o.uuid,CASE WHEN ed.from_entity_id=?1 THEN et.label ELSE COALESCE(inv.label,et.label) END,ed.description,(SELECT count(DISTINCT source_id) FROM citations WHERE edge_id=ed.id) FROM edges ed JOIN edge_types et ON et.key=ed.edge_type LEFT JOIN edge_types inv ON inv.key=et.inverse_key JOIN entities o ON o.id=CASE WHEN ed.from_entity_id=?1 THEN ed.to_entity_id ELSE ed.from_entity_id END WHERE ed.uuid=?2 AND (ed.from_entity_id=?1 OR ed.to_entity_id=?1)",params![root.id,edge.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?.ok_or(CoreError::InvalidQuery("no such relationship"))?;
        let other = entity(self.conn(), uuid(&other)?)?;
        let review = GraphReview {
            plan_sha256: String::new(),
            subject: root.name.clone(),
            relationship: label,
            other: other.name.clone(),
            kind: other.kind.clone(),
            creates_entity: false,
            removing: true,
            description,
            source_count,
        };
        self.graph_plan(root, GraphChange::Unlink { other, edge }, review)
    }

    fn graph_plan(
        &self,
        root: EntityRef,
        change: GraphChange,
        mut review: GraphReview,
    ) -> Result<GraphPlan> {
        let body =
            serde_json::to_vec(&(self.uuid(), &root, &change)).map_err(|_| CoreError::Crypto)?;
        review.plan_sha256 = hex::encode(Sha256::digest(body));
        Ok(GraphPlan {
            vault: self.uuid(),
            root,
            change,
            review,
        })
    }

    pub fn apply_graph(&self, confirmed: ConfirmedGraph) -> Result<()> {
        let p = confirmed.0;
        if p.vault != self.uuid() {
            return Err(CoreError::PlanMismatch);
        }
        let tx = Transaction::new_unchecked(self.conn(), TransactionBehavior::Immediate)?;
        let root = entity(&tx, p.root.uuid)?;
        if root.rev != p.root.rev || root.id != p.root.id {
            return Err(CoreError::Conflict("graph changed after review"));
        }
        let now = super::now_ms();
        let (other, edge, op, created) = match p.change {
            GraphChange::Link {
                other,
                create,
                edge_type,
                symmetric,
                description,
            } => {
                let oid = if create {
                    tx.execute("INSERT INTO entities(uuid,kind,display_name,sort_key,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?5)",params![other.uuid.to_string(),other.kind,other.name,norm_text(&other.name),now])?;
                    tx.last_insert_rowid()
                } else {
                    let current = entity(&tx, other.uuid)?;
                    if current.rev != other.rev
                        || current.id != other.id
                        || link_exists(&tx, root.id, current.id, &edge_type)?
                    {
                        return Err(CoreError::Conflict("graph changed after review"));
                    }
                    current.id
                };
                let (a, b) = if symmetric && root.id > oid {
                    (oid, root.id)
                } else {
                    (root.id, oid)
                };
                let edge = Uuid::now_v7();
                tx.execute("INSERT INTO edges(uuid,from_entity_id,to_entity_id,edge_type,description,created_at,updated_at) VALUES (?1,?2,?3,?4,?5,?6,?6)",params![edge.to_string(),a,b,edge_type,description,now])?;
                (EntityRef { id: oid, ..other }, edge, "insert", create)
            }
            GraphChange::Unlink { other, edge } => {
                let current = entity(&tx, other.uuid)?;
                if current.rev != other.rev || current.id != other.id {
                    return Err(CoreError::Conflict("graph changed after review"));
                }
                if tx.execute("DELETE FROM edges WHERE uuid=?1 AND ((from_entity_id=?2 AND to_entity_id=?3) OR (from_entity_id=?3 AND to_entity_id=?2))",params![edge.to_string(),root.id,other.id])?!=1{return Err(CoreError::Conflict("graph changed after review"));}
                (other, edge, "delete", false)
            }
        };
        tx.execute(
            "UPDATE entities SET rev=rev+1,updated_at=?1 WHERE id IN (?2,?3)",
            params![now, root.id, other.id],
        )?;
        let summary = if op == "delete" {
            "removed 1 relationship"
        } else if created {
            "added 1 entity and 1 relationship"
        } else {
            "added 1 relationship"
        };
        tx.execute("INSERT INTO change_sets(uuid,origin,plan_sha256,summary,confirmed_at) VALUES (?1,'gui',?2,?3,?4)",params![Uuid::now_v7().to_string(),p.review.plan_sha256,summary,now])?;
        let cs = tx.last_insert_rowid();
        let relation = serde_json::json!({"person":root.uuid,"other":other.uuid}).to_string();
        let (before, after) = if op == "insert" {
            (None, Some(relation))
        } else {
            (Some(relation), None)
        };
        tx.execute("INSERT INTO change_log(change_set_id,op,entity,entity_ref,before_json,after_json) VALUES (?1,?2,'edges',?3,?4,?5)",params![cs,op,edge.to_string(),before,after])?;
        if created {
            tx.execute("INSERT INTO change_log(change_set_id,op,entity,entity_ref,after_json) VALUES (?1,'insert','entities',?2,'{}')",params![cs,other.uuid.to_string()])?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn uuid(s: &str) -> Result<Uuid> {
    Uuid::parse_str(s).map_err(|_| CoreError::NotAVault)
}

impl Vault {
    /// Read the live neighborhood of an entity, including archived entities. Traversal follows
    /// both ends of an edge, but the result preserves its stored direction. The read transaction
    /// gives the entire graph one database snapshot, even during another process's edits.
    pub fn relationship_graph(&self, root: Uuid, depth: u32) -> Result<RelationshipGraph> {
        if !(1..=MAX_GRAPH_DEPTH).contains(&depth) {
            return Err(CoreError::InvalidQuery(
                "graph depth must be between 1 and 3",
            ));
        }
        let tx = self.conn().unchecked_transaction()?;
        let root_row = tx.query_row(
            "SELECT id, display_name, kind, status FROM entities WHERE uuid = ?1 AND deleted_at IS NULL",
            [root.to_string()],
            |r| Ok((r.get::<_, i64>(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).optional()?;
        let Some((root_id, name, kind, status)) = root_row else {
            return Err(CoreError::InvalidQuery("no live entity has that id"));
        };
        let mut graph = RelationshipGraph {
            root,
            nodes: vec![GraphNode {
                uuid: root,
                name,
                kind,
                status,
                depth: 0,
            }],
            edges: Vec::new(),
            truncated: false,
        };
        let mut seen = HashMap::from([(root_id, root)]);
        let mut queue = VecDeque::from([(root_id, 0u32)]);
        // Deduplicate before the LIMIT: multiple relationship types to the same neighbor must
        // not use up the node budget. Both indexed edge directions are considered.
        {
            let mut stmt = tx.prepare(
                "SELECT e.id,e.uuid,e.display_name,e.kind,e.status FROM entities e JOIN (
                   SELECT to_entity_id AS neighbor FROM edges WHERE from_entity_id=?1
                   UNION SELECT from_entity_id FROM edges WHERE to_entity_id=?1
                 ) n ON e.id=n.neighbor WHERE e.deleted_at IS NULL
                 ORDER BY e.sort_key,e.id LIMIT ?2",
            )?;
            while let Some((id, distance)) = queue.pop_front() {
                if distance >= depth {
                    continue;
                }
                let mut rows = stmt.query(params![id, (MAX_NODES + 1) as u32])?;
                while let Some(row) = rows.next()? {
                    let next_id: i64 = row.get(0)?;
                    if seen.contains_key(&next_id) {
                        continue;
                    }
                    if seen.len() == MAX_NODES {
                        graph.truncated = true;
                        break;
                    }
                    let next_uuid = uuid(&row.get::<_, String>(1)?)?;
                    seen.insert(next_id, next_uuid);
                    graph.nodes.push(GraphNode {
                        uuid: next_uuid,
                        name: row.get(2)?,
                        kind: row.get(3)?,
                        status: row.get(4)?,
                        depth: distance + 1,
                    });
                    queue.push_back((next_id, distance + 1));
                }
            }
        }
        // Return the induced subgraph: this includes links between neighbors as well as the
        // edges used to reach them. IDs are bound individually, never used as SQL text.
        let selected: Vec<i64> = seen.keys().copied().collect();
        let placeholders = std::iter::repeat_n("?", selected.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "WITH chosen(id) AS (SELECT id FROM entities WHERE id IN ({placeholders}))
             SELECT ed.uuid,ed.from_entity_id,ed.to_entity_id,et.label,inv.label,et.symmetric,
                    ed.description,ed.valid_from,ed.valid_to,
                    (SELECT COUNT(DISTINCT c.source_id) FROM citations c WHERE c.edge_id=ed.id)
             FROM edges ed JOIN chosen a ON a.id=ed.from_entity_id JOIN chosen b ON b.id=ed.to_entity_id
             JOIN edge_types et ON et.key=ed.edge_type LEFT JOIN edge_types inv ON inv.key=et.inverse_key
             ORDER BY ed.id LIMIT {}", MAX_EDGES + 1
        );
        {
            let mut stmt = tx.prepare(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(selected))?;
            while let Some(row) = rows.next()? {
                if graph.edges.len() == MAX_EDGES {
                    graph.truncated = true;
                    break;
                }
                let from = seen
                    .get(&row.get::<_, i64>(1)?)
                    .copied()
                    .ok_or(CoreError::NotAVault)?;
                let to = seen
                    .get(&row.get::<_, i64>(2)?)
                    .copied()
                    .ok_or(CoreError::NotAVault)?;
                graph.edges.push(GraphEdge {
                    uuid: uuid(&row.get::<_, String>(0)?)?,
                    from,
                    to,
                    label: row.get(3)?,
                    inverse_label: row.get(4)?,
                    symmetric: row.get(5)?,
                    description: row.get(6)?,
                    valid_from: row.get(7)?,
                    valid_to: row.get(8)?,
                    source_count: row.get(9)?,
                });
            }
        }
        tx.commit()?;
        Ok(graph)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::vault::{InitOptions, VaultName, VaultPaths, kdf::KdfParams};
    use secrecy::SecretString;

    #[test]
    fn graph_follows_both_directions_handles_cycles_and_hides_deleted_entities() {
        let tmp = tempfile::tempdir().unwrap();
        let v = Vault::init(
            VaultPaths::in_dir(tmp.path()),
            &SecretString::from("throwaway graph fixture".to_string()),
            InitOptions {
                kdf: Some(KdfParams::FLOOR),
                ..InitOptions::new(VaultName::new("Graph").unwrap())
            },
        )
        .unwrap()
        .vault;
        // Synthetic rows, including entity kinds the person editor cannot create yet.
        let conn = v.conn();
        let ids: Vec<Uuid> = (0..5).map(|_| Uuid::now_v7()).collect();
        for (i, kind) in ["person", "organization", "place", "account", "person"]
            .iter()
            .enumerate()
        {
            conn.execute("INSERT INTO entities(id,uuid,kind,display_name,sort_key,created_at,updated_at,deleted_at)
                VALUES (?1,?2,?3,?4,?4,1,1,?5)", params![(i + 1) as i64, ids[i].to_string(), kind, format!("Fixture {i}"), (i == 4).then_some(2)]).unwrap();
        }
        for (from, to, edge_type) in [
            (2, 1, "employs"),
            (2, 3, "located_in"),
            (3, 4, "contains"),
            (4, 2, "associate"),
            (1, 5, "friend"),
        ] {
            conn.execute("INSERT INTO edges(uuid,from_entity_id,to_entity_id,edge_type,created_at,updated_at) VALUES (?1,?2,?3,?4,1,1)", params![Uuid::now_v7().to_string(),from,to,edge_type]).unwrap();
        }
        let direct = v.relationship_graph(ids[0], 1).unwrap();
        assert_eq!(direct.nodes.len(), 2);
        assert_eq!(direct.edges.len(), 1);
        assert_eq!(direct.edges[0].to, ids[0]);
        let expanded = v.relationship_graph(ids[0], 3).unwrap();
        assert_eq!(expanded.nodes.len(), 4);
        assert_eq!(expanded.edges.len(), 4);
        assert!(!expanded.nodes.iter().any(|n| n.uuid == ids[4]));
        assert!(v.relationship_graph(ids[4], 1).is_err());
        assert!(v.relationship_graph(ids[0], 4).is_err());
        let plan = v
            .plan_graph_link(
                ids[0],
                None,
                "organization",
                "Fixture Group",
                "member_of",
                Some("Test relation"),
            )
            .unwrap();
        assert!(v.find_graph_entities("Fixture Group").unwrap().is_empty());
        let token = ConfirmToken::from_human_confirmation(plan.sha256());
        v.apply_graph(plan.confirm(token).unwrap()).unwrap();
        let group = v.find_graph_entities("Fixture Group").unwrap()[0].uuid;
        let graph = v.relationship_graph(ids[0], 1).unwrap();
        let edge = graph.edges.iter().find(|e| e.to == group).unwrap().uuid;
        assert!(
            v.plan_graph_link(ids[0], Some(group), "", "", "member_of", None)
                .is_err()
        );
        let remove = v.plan_graph_unlink(ids[0], edge).unwrap();
        let stale = v.plan_graph_unlink(ids[0], edge).unwrap();
        let token = ConfirmToken::from_human_confirmation(remove.sha256());
        v.apply_graph(remove.confirm(token).unwrap()).unwrap();
        let token = ConfirmToken::from_human_confirmation(stale.sha256());
        assert!(v.apply_graph(stale.confirm(token).unwrap()).is_err());
        assert_eq!(v.find_graph_entities("Fixture Group").unwrap().len(), 1);
    }
}
