//! `pd search`.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, ValueEnum};
use proxydossier_core::vault::search::MAX_LIMIT;
use proxydossier_core::{HitKind, SearchOptions, short_id};

use crate::{prompt, session};

#[derive(Clone, Copy, ValueEnum)]
pub enum KindArg {
    Person,
    Alias,
    Field,
    Note,
}

impl From<KindArg> for HitKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Person => HitKind::Person,
            KindArg::Alias => HitKind::Alias,
            KindArg::Field => HitKind::Field,
            KindArg::Note => HitKind::Note,
        }
    }
}

#[derive(Args)]
pub struct SearchArgs {
    /// What to look for. Leave it out and you are asked at the terminal, so the name never
    /// lands in your shell history.
    query: Option<String>,

    /// Only this kind of match (repeat for several).
    #[arg(long, value_enum)]
    kind: Vec<KindArg>,

    /// Only people with this tag.
    #[arg(long)]
    tag: Option<String>,

    /// Substring search (handles, emails, phone fragments; at least 3 characters).
    #[arg(long, conflicts_with = "raw")]
    trgm: bool,

    /// Pass the query to the search engine as-is (AND, OR, NOT, "phrases", prefix*).
    #[arg(long)]
    raw: bool,

    /// Maximum results.
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_LIMIT)))]
    limit: u32,
}

/// Search results come from imported data, so they are untrusted text: remove anything a
/// terminal could interpret (escape sequences, bidi overrides) before printing.
pub fn clean_for_terminal(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

pub fn run(cli_vault: Option<PathBuf>, json: bool, args: SearchArgs) -> Result<()> {
    prompt::require_tty()?;
    let query = match args.query {
        Some(q) => q,
        None => prompt::line("Search for", None)?,
    };
    let vault = session::open_vault(cli_vault, false)?;
    let opts = SearchOptions {
        kinds: args.kind.into_iter().map(Into::into).collect(),
        tag: args.tag,
        substring: args.trgm,
        raw: args.raw,
        limit: args.limit,
    };
    let hits = vault.search(&query, &opts)?;

    if json {
        let rows: Vec<_> = hits
            .iter()
            .map(|h| {
                serde_json::json!({
                    "uuid": h.entity_uuid.hyphenated().to_string(),
                    "kind": h.entity_kind,
                    "display_name": h.display_name,
                    "match": h.hit_kind.as_str(),
                    "snippet": h.snippet,
                    "score": h.score,
                })
            })
            .collect();
        println!("{}", serde_json::Value::Array(rows));
    } else if hits.is_empty() {
        println!("No matches.");
    } else {
        for h in &hits {
            println!(
                "{}  {}  [{}]  {}",
                short_id(&h.entity_uuid),
                clean_for_terminal(&h.display_name),
                h.hit_kind.as_str(),
                clean_for_terminal(&h.snippet)
            );
        }
        println!("{} match(es).", hits.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_text_is_cleaned() {
        assert_eq!(clean_for_terminal("a\u{1b}[31mred\u{7}b"), "a [31mred b");
        assert_eq!(clean_for_terminal("x\u{202E}evil\u{2066}"), "x evil ");
        assert_eq!(clean_for_terminal("José 山田"), "José 山田");
        assert_eq!(clean_for_terminal("line1\nline2\r"), "line1 line2 ");
    }
}
