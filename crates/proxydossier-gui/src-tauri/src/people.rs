//! The people list, search, sidebar counts, profile and history. Read-only: nothing here writes to the vault. Reading is core's `list_people`, `search`,
//! `people_counts`, `person_detail` and `person_history`; this file only reshapes the result for
//! the page and keeps the page from asking for more than it should (a bounded list, a parsed id).

use proxydossier_core::plan::PersonStatus;
use proxydossier_core::vault::people::RECENT_DAYS;
use proxydossier_core::{HitKind, ListOptions, ListSort, SearchOptions, short_id};
use serde::Serialize;
use tauri::State;
use uuid::Uuid;

use crate::error::{UiError, UiResult};
use crate::state::AppState;

/// The most rows the list ever returns. The page says so when it is reached.
const LIST_LIMIT: u32 = 500;
const SEARCH_LIMIT: u32 = 100;
/// Longest search text accepted from the page.
const QUERY_MAX_CHARS: usize = 200;

#[derive(Debug, Serialize)]
pub struct PersonRow {
    pub uuid: String,
    pub name: String,
    /// `active`, `archived`, or empty for a search hit (a hit does not carry it).
    pub status: String,
    pub tags: Vec<String>,
    pub updated_at_ms: i64,
    /// The line under the name: employer, else job title, else summary.
    pub subtitle: Option<String>,
    /// For a search hit: what kind of record matched (`person`, `alias`, `field`, `note`) and the
    /// matching text with `[` `]` around the match. The page shows it as text only.
    pub matched: Option<String>,
    pub snippet: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PeopleView {
    pub rows: Vec<PersonRow>,
    /// True when the list was cut at its limit, so the page can say "narrow the search".
    pub truncated: bool,
    pub searching: bool,
}

/// Which people the list shows. Anything else is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Show {
    Active,
    /// Live people (active or archived) changed in the last `RECENT_DAYS` days, newest first.
    Recent,
    Archived,
    Deleted,
}

fn parse_show(s: &str) -> Option<Show> {
    match s {
        "active" => Some(Show::Active),
        "recent" => Some(Show::Recent),
        "archived" => Some(Show::Archived),
        "deleted" => Some(Show::Deleted),
        _ => None,
    }
}

/// The clock, in Unix ms. Used only to decide what "recently edited" covers.
fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn recent_since(now: i64) -> i64 {
    now.saturating_sub(RECENT_DAYS * 24 * 60 * 60 * 1000)
}

fn parse_sort(s: &str) -> Option<ListSort> {
    match s {
        "name" => Some(ListSort::Name),
        "updated" => Some(ListSort::Updated),
        _ => None,
    }
}

/// The search text, trimmed and capped. Empty means "no search".
fn clean_query(q: Option<String>) -> Option<String> {
    let q = q?;
    let q: String = q.trim().chars().take(QUERY_MAX_CHARS).collect();
    (!q.is_empty()).then_some(q)
}

fn clean_tag(t: Option<String>) -> Option<String> {
    let t = t?;
    let t = t.trim();
    (!t.is_empty() && t.chars().count() <= 64).then(|| t.to_string())
}

/// List the people, or search them when `query` has text. `show` is `active`, `archived` or
/// `deleted` (a search covers live people whatever `show` is); `sort` is `name` or `updated`.
#[tauri::command]
pub async fn people_list(
    state: State<'_, AppState>,
    query: Option<String>,
    tag: Option<String>,
    show: String,
    sort: String,
) -> UiResult<PeopleView> {
    let show = parse_show(&show).ok_or_else(|| UiError::new("refused", "unknown list filter"))?;
    let sort = parse_sort(&sort).ok_or_else(|| UiError::new("refused", "unknown sort order"))?;
    let tag = clean_tag(tag);
    let s = state.lock()?;
    let vault = &s.vault()?.vault;

    if let Some(q) = clean_query(query) {
        let opts = SearchOptions {
            tag,
            limit: SEARCH_LIMIT,
            ..SearchOptions::default()
        };
        let hits = vault.search(&q, &opts)?;
        let mut seen = std::collections::HashSet::new();
        let mut rows = Vec::new();
        for hit in hits {
            if hit.entity_kind != "person" || !seen.insert(hit.entity_uuid) {
                continue;
            }
            rows.push(PersonRow {
                uuid: hit.entity_uuid.hyphenated().to_string(),
                name: hit.display_name,
                status: String::new(),
                tags: Vec::new(),
                updated_at_ms: 0,
                subtitle: None,
                matched: Some(
                    match hit.hit_kind {
                        HitKind::Person => "person",
                        HitKind::Alias => "alias",
                        HitKind::Field => "field",
                        HitKind::Note => "note",
                    }
                    .to_string(),
                ),
                snippet: Some(hit.snippet),
            });
        }
        let truncated = rows.len() >= SEARCH_LIMIT as usize;
        return Ok(PeopleView {
            rows,
            truncated,
            searching: true,
        });
    }

    let opts = ListOptions {
        tag,
        // "Recently edited" always reads newest first.
        sort: if show == Show::Recent {
            ListSort::Updated
        } else {
            sort
        },
        deleted: show == Show::Deleted,
        status: match show {
            Show::Active => Some(PersonStatus::Active),
            Show::Archived => Some(PersonStatus::Archived),
            Show::Recent | Show::Deleted => None,
        },
        updated_since: (show == Show::Recent).then(|| recent_since(now_ms())),
        limit: LIST_LIMIT,
    };
    let people = vault.list_people(&opts)?;
    let truncated = people.len() >= LIST_LIMIT as usize;
    let rows = people
        .into_iter()
        .map(|p| PersonRow {
            uuid: p.uuid.hyphenated().to_string(),
            name: p.display_name,
            status: p.status,
            tags: p.tags,
            updated_at_ms: p.updated_at_ms,
            subtitle: p.subtitle,
            matched: None,
            snippet: None,
        })
        .collect();
    Ok(PeopleView {
        rows,
        truncated,
        searching: false,
    })
}

/// One citation: where a fact came from. Sources are recorded, never graded, so no rating
/// is sent to the page.
#[derive(Debug, Serialize)]
pub struct Cite {
    /// Groups the citations of one source on the Sources tab.
    pub source_id: String,
    pub source_title: String,
    pub source_kind: String,
    pub locator: Option<String>,
    pub source_notes: Option<String>,
    pub source_added_ms: i64,
}

fn cite(c: &proxydossier_core::vault::people::CiteView) -> Cite {
    Cite {
        source_id: c.source_uuid.hyphenated().to_string(),
        source_title: c.source_title.clone(),
        source_kind: c.source_kind.clone(),
        locator: c.locator.clone(),
        source_notes: c.source_notes.clone(),
        source_added_ms: c.source_added_ms,
    }
}

fn cites(list: &[proxydossier_core::vault::people::CiteView]) -> Vec<Cite> {
    list.iter().map(cite).collect()
}

#[derive(Debug, Serialize)]
pub struct AliasOut {
    pub kind: String,
    pub value: String,
    pub platform: Option<String>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub cites: Vec<Cite>,
}

#[derive(Debug, Serialize)]
pub struct FieldOut {
    /// The registry key (`email`, `job_title`, ...): decides which card the field goes on.
    pub key: String,
    /// `text`, `date`, `number`, `bool`, `url`, `email`, `phone` or `json`.
    pub value_type: String,
    pub field_label: String,
    pub label: Option<String>,
    pub value: String,
    pub input_value: String,
    pub section: Option<String>,
    pub options: Vec<String>,
    pub ref_person: Option<(Uuid, String)>,
    pub valid_from: Option<String>,
    pub valid_to: Option<String>,
    pub cites: Vec<Cite>,
}

#[derive(Debug, Serialize)]
pub struct NoteOut {
    pub uuid: String,
    pub title: Option<String>,
    pub body: String,
    pub pinned: bool,
    pub updated_at_ms: i64,
    pub cites: Vec<Cite>,
}

#[derive(Debug, Serialize)]
pub struct RelationshipOut {
    pub label: String,
    pub edge_type: String,
    pub other_uuid: String,
    pub other_name: String,
    pub other_kind: String,
    pub description: Option<String>,
    pub cites: Vec<Cite>,
}

#[derive(Debug, Serialize)]
pub struct PersonCiteOut {
    pub field: String,
    pub cite: Cite,
}

#[derive(Debug, Serialize)]
pub struct ProfileView {
    pub uuid: String,
    pub short_id: String,
    pub display_name: String,
    pub given_name: Option<String>,
    pub middle_name: Option<String>,
    pub family_name: Option<String>,
    pub name_suffix: Option<String>,
    pub birth_date: Option<String>,
    pub death_date: Option<String>,
    pub summary: Option<String>,
    pub deleted: bool,
    pub status: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub tags: Vec<String>,
    pub aliases: Vec<AliasOut>,
    pub fields: Vec<FieldOut>,
    pub field_defs: Vec<proxydossier_core::vault::people::FieldDefView>,
    pub field_sections: Vec<String>,
    pub notes: Vec<NoteOut>,
    pub relationships: Vec<RelationshipOut>,
    pub relationship_types: Vec<(String, String)>,
    pub person_cites: Vec<PersonCiteOut>,
}

/// Everything stored about one person, with the source of each fact. A soft-deleted person is
/// shown too (flagged `deleted`), so the Deleted list can be opened.
#[tauri::command]
pub async fn person_get(state: State<'_, AppState>, uuid: String) -> UiResult<ProfileView> {
    let id = Uuid::parse_str(uuid.trim())
        .map_err(|_| UiError::new("refused", "that is not a person id"))?;
    let s = state.lock()?;
    let d = s.vault()?.vault.person_detail(id, true)?;
    let field_defs = s.vault()?.vault.fields_for(id)?;
    let field_sections = s.vault()?.vault.field_sections()?;
    Ok(ProfileView {
        uuid: d.uuid.hyphenated().to_string(),
        short_id: short_id(&d.uuid),
        display_name: d.display_name,
        given_name: d.given_name,
        middle_name: d.middle_name,
        family_name: d.family_name,
        name_suffix: d.name_suffix,
        birth_date: d.birth_date,
        death_date: d.death_date,
        summary: d.summary,
        deleted: d.deleted,
        status: d.status,
        created_at_ms: d.created_at_ms,
        updated_at_ms: d.updated_at_ms,
        tags: d.tags,
        aliases: d
            .aliases
            .iter()
            .map(|a| AliasOut {
                kind: a.kind.clone(),
                value: a.value.clone(),
                platform: a.platform.clone(),
                valid_from: a.valid_from.clone(),
                valid_to: a.valid_to.clone(),
                cites: cites(&a.cites),
            })
            .collect(),
        fields: d
            .fields
            .iter()
            .map(|f| FieldOut {
                key: f.key.clone(),
                value_type: f.value_type.clone(),
                field_label: f.field_label.clone(),
                label: f.label.clone(),
                value: f.value.clone(),
                input_value: f.input_value.clone(),
                section: f.section.clone(),
                options: f.options.clone(),
                ref_person: f.ref_person.clone(),
                valid_from: f.valid_from.clone(),
                valid_to: f.valid_to.clone(),
                cites: cites(&f.cites),
            })
            .collect(),
        field_defs,
        field_sections,
        notes: d
            .notes
            .iter()
            .map(|n| NoteOut {
                uuid: n.uuid.hyphenated().to_string(),
                title: n.title.clone(),
                body: n.body.clone(),
                pinned: n.pinned,
                updated_at_ms: n.updated_at_ms,
                cites: cites(&n.cites),
            })
            .collect(),
        relationships: d
            .relationships
            .iter()
            .map(|r| RelationshipOut {
                label: r.label.clone(),
                edge_type: r.edge_type.clone(),
                other_uuid: r.other_uuid.hyphenated().to_string(),
                other_name: r.other_name.clone(),
                other_kind: r.other_kind.clone(),
                description: r.description.clone(),
                cites: cites(&r.cites),
            })
            .collect(),
        relationship_types: s.vault()?.vault.relationship_types()?,
        person_cites: d
            .person_cites
            .iter()
            .map(|c| PersonCiteOut {
                field: c.field.clone(),
                cite: cite(&c.cite),
            })
            .collect(),
    })
}

#[derive(Debug, Serialize)]
pub struct TagOut {
    pub name: String,
    pub people: u32,
}

/// The sidebar: how many people are in each list, and the tags in use.
#[derive(Debug, Serialize)]
pub struct CountsView {
    pub active: u32,
    pub recent: u32,
    pub archived: u32,
    pub deleted: u32,
    pub tags: Vec<TagOut>,
}

#[tauri::command]
pub async fn people_counts(state: State<'_, AppState>) -> UiResult<CountsView> {
    let s = state.lock()?;
    let c = s.vault()?.vault.people_counts(now_ms())?;
    Ok(CountsView {
        active: c.active,
        recent: c.recent,
        archived: c.archived,
        deleted: c.deleted,
        tags: c
            .tags
            .into_iter()
            .map(|t| TagOut {
                name: t.name,
                people: t.people,
            })
            .collect(),
    })
}

/// One confirmed change that touched a person. The summary holds counts only, never values.
#[derive(Debug, Serialize)]
pub struct HistoryOut {
    pub origin: String,
    pub action: String,
    pub summary: String,
    pub confirmed_at_ms: i64,
}

#[tauri::command]
pub async fn person_history(state: State<'_, AppState>, uuid: String) -> UiResult<Vec<HistoryOut>> {
    let id = Uuid::parse_str(uuid.trim())
        .map_err(|_| UiError::new("refused", "that is not a person id"))?;
    let s = state.lock()?;
    let h = s.vault()?.vault.person_history(id)?;
    Ok(h.into_iter()
        .map(|e| HistoryOut {
            origin: e.origin,
            action: e.action,
            summary: e.summary,
            confirmed_at_ms: e.confirmed_at_ms,
        })
        .collect())
}

#[tauri::command]
pub async fn relationship_graph(
    state: State<'_, AppState>,
    uuid: String,
    depth: u32,
) -> UiResult<proxydossier_core::vault::graph::RelationshipGraph> {
    let id =
        Uuid::parse_str(&uuid).map_err(|_| UiError::new("refused", "that is not an entity id"))?;
    let s = state.lock()?;
    Ok(s.vault()?.vault.relationship_graph(id, depth)?)
}

#[tauri::command]
pub async fn graph_find(
    state: State<'_, AppState>,
    query: String,
) -> UiResult<Vec<proxydossier_core::vault::graph::GraphNode>> {
    Ok(state.lock()?.vault()?.vault.find_graph_entities(&query)?)
}

#[derive(serde::Deserialize)]
pub struct GraphLinkRequest {
    pub root: Uuid,
    pub existing: Option<Uuid>,
    pub kind: String,
    pub name: String,
    pub edge_type: String,
    pub description: Option<String>,
}

#[tauri::command]
pub async fn graph_link_review(
    state: State<'_, AppState>,
    request: GraphLinkRequest,
) -> UiResult<serde_json::Value> {
    let mut s = state.lock()?;
    let plan = s.vault()?.vault.plan_graph_link(
        request.root,
        request.existing,
        &request.kind,
        &request.name,
        &request.edge_type,
        request.description.as_deref(),
    )?;
    let review = serde_json::to_value(plan.review())
        .map_err(|_| UiError::state("graph preview could not be prepared"))?;
    s.graph = Some(plan);
    Ok(review)
}

#[tauri::command]
pub async fn graph_unlink_review(
    state: State<'_, AppState>,
    root: Uuid,
    edge: Uuid,
) -> UiResult<serde_json::Value> {
    let mut s = state.lock()?;
    let plan = s.vault()?.vault.plan_graph_unlink(root, edge)?;
    let review = serde_json::to_value(plan.review())
        .map_err(|_| UiError::state("graph preview could not be prepared"))?;
    s.graph = Some(plan);
    Ok(review)
}

#[tauri::command]
pub async fn graph_cancel(state: State<'_, AppState>) -> UiResult<()> {
    state.lock()?.graph = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn recent_means_the_last_fourteen_days() {
        let day = 24 * 60 * 60 * 1000;
        assert_eq!(recent_since(100 * day), 86 * day);
        assert_eq!(recent_since(0), -14 * day);
    }

    #[test]
    fn filters_and_sorts_are_a_fixed_set() {
        assert_eq!(parse_show("active"), Some(Show::Active));
        assert_eq!(parse_show("recent"), Some(Show::Recent));
        assert_eq!(parse_show("archived"), Some(Show::Archived));
        assert_eq!(parse_show("deleted"), Some(Show::Deleted));
        assert_eq!(parse_show("all; DROP TABLE"), None);
        assert!(parse_sort("name").is_some());
        assert!(parse_sort("updated").is_some());
        assert!(parse_sort("rowid").is_none());
    }

    #[test]
    fn query_is_trimmed_capped_and_empty_means_no_search() {
        assert_eq!(clean_query(None), None);
        assert_eq!(clean_query(Some("   ".into())), None);
        assert_eq!(clean_query(Some("  ada ".into())).unwrap(), "ada");
        let long = "x".repeat(QUERY_MAX_CHARS + 50);
        assert_eq!(
            clean_query(Some(long)).unwrap().chars().count(),
            QUERY_MAX_CHARS
        );
    }

    #[test]
    fn tag_must_be_short_and_non_empty() {
        assert_eq!(clean_tag(Some(" vendor ".into())).unwrap(), "vendor");
        assert_eq!(clean_tag(Some("".into())), None);
        assert_eq!(clean_tag(Some("t".repeat(65))), None);
    }
}
