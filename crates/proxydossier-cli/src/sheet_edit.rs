//! The editor-based person edit: build the edit sheet, open it in the person's editor, turn what
//! comes back into a plan, and offer to open the editor again when the plan has problems or the
//! person answers `e` at the confirm prompt.
//!
//! All parsing, comparing and checking happens in `proxydossier-core`. This file only moves text
//! between core and the editor and prints problems by place. Nothing here writes to the vault.

use anyhow::Result;
use proxydossier_core::plan::{CiteInput, Plan};
use proxydossier_core::{CoreError, Vault};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::editor::{self, PlaintextAck};
use crate::exit::Declined;
use crate::{prompt, template_cmd};

/// One person's editing session. Holds the latest text so that opening the editor again starts
/// from the person's own last version, not from scratch. The text is wiped when this is dropped.
pub struct EditorSession {
    who: Uuid,
    cite: Option<CiteInput>,
    text: Zeroizing<String>,
    ack: PlaintextAck,
}

impl EditorSession {
    /// Read the person, then explain the plaintext copy and ask for a `y` before anything is
    /// written to disk.
    pub fn begin(vault: &Vault, who: Uuid, cite: Option<CiteInput>) -> Result<Self> {
        let text = vault.edit_sheet(who)?;
        let ack = editor::ask_plaintext_ack()?;
        Ok(Self {
            who,
            cite,
            text,
            ack,
        })
    }

    /// Open the editor on the current text and build the plan for what comes back. A sheet with
    /// problems is not lost: the problems are printed by place and the editor can be reopened on
    /// the same text. Declining that ends the edit with nothing changed.
    pub fn next_plan(&mut self, vault: &Vault) -> Result<Plan> {
        loop {
            self.text = editor::edit_text(&self.ack, &self.text)?;
            match vault.plan_person_edit_from_sheet(self.who, &self.text, self.cite.clone()) {
                Ok(plan) => return Ok(plan),
                Err(CoreError::Validation(issues)) => {
                    eprintln!("The edited sheet has problems; nothing was changed:");
                    template_cmd::print_issues(&issues);
                    eprintln!(
                        "  (Numbers in brackets count from 0: the first block of each kind is 0.)"
                    );
                    let again = prompt::console_line("Open the editor again to fix it? [Y/n] ")?;
                    let wants = again.is_some_and(|l| {
                        !matches!(l.trim().to_ascii_lowercase().as_str(), "n" | "no")
                    });
                    if !wants {
                        return Err(Declined("not committed; nothing was written").into());
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}
