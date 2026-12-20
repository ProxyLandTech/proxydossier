// 16 Diff/Merge window and 17 Merge confirm. Shows what a received vault copy would add and
// where it conflicts. The person ticks people and answers every conflict (no default answer);
// "Review merge" builds the plan in core, the confirm dialog shows it, and "Merge" applies exactly
// that plan. Everything from the received file is untrusted text and is only ever set as text.

import { go, refreshOpen, report, state } from "../app";
import { clean, factLabel, h, plural } from "../lib/dom";
import { icon } from "../lib/icons";
import {
  AppError,
  merge,
  vaults,
  type Conflict,
  type PersonView,
  type PickName,
  type PlanView,
  type ProposalView,
} from "../lib/ipc";
import { actions, avatar, badge, busy, button, dialogTitle, secretField, showDialog, toast, type Tone } from "../lib/ui";

// ------------------------------------------------------------------ choices (kept across redraws)

interface Choices {
  accepted: Set<string>;
  picks: Map<string, PickName>;
  selected: string | null;
}

let choices: Choices = { accepted: new Set(), picks: new Map(), selected: null };

const key = (person: string, conflict: number) => `${person}#${conflict}`;

function openConflicts(p: ProposalView): number {
  let left = 0;
  for (const person of p.people) {
    if (!choices.accepted.has(person.uuid)) continue;
    for (const c of person.conflicts) if (!choices.picks.has(key(person.uuid, c.id))) left++;
  }
  return left;
}

// ------------------------------------------------------------------ entry: choose file, passphrase

export async function startMerge(): Promise<void> {
  let fileName: string | null;
  try {
    fileName = await merge.chooseFile();
  } catch (e) {
    report(e);
    return;
  }
  if (!fileName) return;
  const pass = secretField("Transfer passphrase", "merge-pass");
  const openBtn = button("primary", "Open the copy", () => void doOpen());
  const close = showDialog(
    [
      dialogTitle("merge-open-title", "Open a vault copy"),
      h("p", { class: "pl-muted" }, "File: ", h("span", { class: "break-anywhere text-ink" }, clean(fileName, 120))),
      pass.wrap,
      h("p", { class: "pl-small pl-muted -mt-2" }, "The one-time passphrase the sender gave you, not your own vault passphrase. Opening the copy writes nothing."),
      actions(button("secondary", "Cancel", () => { close(); void merge.cancel(); }), openBtn),
    ],
    { labelledBy: "merge-open-title", width: 520, onClose: () => void merge.cancel() },
  );
  pass.input.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") void doOpen();
  });

  async function doOpen(): Promise<void> {
    const p = pass.take();
    if (!p) {
      pass.showError("Type the transfer passphrase.");
      return;
    }
    pass.clearError();
    try {
      const proposal = await busy(openBtn, "Opening… (a few seconds)", () => merge.open(p));
      close();
      state.proposal = proposal;
      const first = proposal.people.find((x) => x.can_merge) ?? proposal.people[0];
      choices = { accepted: new Set(), picks: new Map(), selected: first ? first.uuid : null };
      go("merge");
    } catch (e) {
      if (e instanceof AppError && e.kind === "handoff_open") pass.showError("The copy could not be opened with that passphrase, or it is damaged.");
      else pass.showError(e instanceof AppError ? e.message : "The copy could not be opened.");
      pass.input.focus();
    }
  }
}

// ------------------------------------------------------------------ words for each outcome

export async function startBundleImport():Promise<void>{
  try{
    const proposal=await merge.chooseBundle();if(!proposal||!state.open)return;
    state.proposal=proposal;
    const first=proposal.people.find(p=>p.can_merge)??proposal.people[0];
    choices={accepted:new Set(),picks:new Map(),selected:first?.uuid??null};
    go("merge");
  }catch(e){report(e);}
}

function statusOf(p: PersonView): [Tone, string] {
  if (p.outcome === "new" && p.lookalikes.length > 0) return ["amber", "Lookalike"];
  switch (p.outcome) {
    case "new":
      return ["blue", "New"];
    case "changed":
      return ["blue", "Changes"];
    case "same":
      return ["grey", "Same"];
    case "purged_here":
      return ["grey", "Blocked"];
    default:
      return ["grey", "Hidden"];
  }
}

function detailOf(p: PersonView, vault: string): string {
  switch (p.outcome) {
    case "new":
      return p.lookalikes[0] ? `New · looks like “${clean(p.lookalikes[0].name, 40)}” in ${vault}` : "New person";
    case "changed": {
      const left = p.conflicts.filter((c) => !choices.picks.has(key(p.uuid, c.id))).length;
      const parts = [`In ${vault}`, plural(p.additions.length, "addition", "additions")];
      if (p.conflicts.length > 0) parts.push(left === 0 ? `${p.conflicts.length} chosen` : `${left} to choose`);
      return parts.join(" · ");
    }
    case "same":
      return `In ${vault} · already the same`;
    case "purged_here":
      return `Purged in ${vault} · cannot come back`;
    default:
      return `Hidden in ${vault} · left alone`;
  }
}

// ------------------------------------------------------------------ the window

export function renderMerge(p: ProposalView): HTMLElement {
  const vault = state.open?.label ?? "this vault";
  const list = h("div", { class: "flex flex-col gap-1.5", role: "list" });
  const detail = h("div", { class: "flex min-w-0 flex-1 flex-col gap-3.5 overflow-auto pb-2" });
  const footerStatus = h("span", { class: "pl-md font-medium" });
  const review = button("primary", "Review merge", () => void doReview());

  function redraw(): void {
    list.replaceChildren(...p.people.map((person) => personRow(person)));
    const sel = p.people.find((x) => x.uuid === choices.selected) ?? p.people[0];
    detail.replaceChildren(...(sel ? personDetail(sel) : [h("p", { class: "pl-muted" }, "This copy holds no people.")]));
    const left = openConflicts(p);
    const accepted = choices.accepted.size;
    if (accepted === 0) {
      footerStatus.textContent = "Tick the people to bring in";
      footerStatus.style.color = "var(--pl-ink-muted)";
    } else if (left > 0) {
      footerStatus.textContent = left === 1 ? "1 choice left" : `${left} choices left`;
      footerStatus.style.color = "var(--pl-warn-ink)";
    } else {
      footerStatus.textContent = "All choices made";
      footerStatus.style.color = "var(--pl-ink-muted)";
    }
    review.disabled = accepted === 0 || left > 0;
  }

  function personRow(person: PersonView): HTMLElement {
    const [tone, word] = statusOf(person);
    const on = choices.accepted.has(person.uuid);
    const check = h(
      "button",
      {
        type: "button",
        class: "pl-check",
        role: "checkbox",
        "aria-checked": on ? "true" : "false",
        "aria-label": `Bring in ${clean(person.name, 80)}`,
        "data-state": person.can_merge ? (on ? "on" : "off") : "off-locked",
        disabled: !person.can_merge,
        onClick: (ev: MouseEvent) => {
          ev.stopPropagation();
          if (on) choices.accepted.delete(person.uuid);
          else choices.accepted.add(person.uuid);
          choices.selected = person.uuid;
          redraw();
        },
      },
      on ? icon("check", 12, 3) : null,
    );
    const main = h(
      "button",
      { type: "button", class: "flex min-w-0 flex-1 items-center gap-3 text-left", onClick: () => { choices.selected = person.uuid; redraw(); } },
      avatar(person.name),
      h("span", { class: "flex min-w-0 flex-1 flex-col" },
        h("span", { class: "person-name font-medium truncate" }, clean(person.name, 80)),
        h("span", { class: "pl-small pl-muted truncate-2" }, detailOf(person, vault))),
      badge(tone, word),
    );
    return h(
      "div",
      {
        class: `person-row${person.can_merge ? "" : " person-row--locked"}`,
        role: "listitem",
        "aria-current": choices.selected === person.uuid ? "true" : "false",
      },
      check,
      main,
    );
  }

  function personDetail(person: PersonView): HTMLElement[] {
    const out: HTMLElement[] = [];
    const sub =
      person.outcome === "new" ? "Not in this vault yet" : person.outcome === "changed" ? `In ${vault} and in the copy · matched by permanent ID` : detailOf(person, vault);
    out.push(
      h("div", { class: "flex items-center gap-3.5" }, avatar(person.name, true),
        h("div", { class: "min-w-0" }, h("div", { class: "pl-title break-anywhere" }, clean(person.name, 120)), h("div", { class: "pl-small pl-muted" }, sub))),
    );
    for (const l of person.lookalikes) {
      out.push(
        h("div", { class: "pl-note pl-note--warn flex items-start gap-2.5 pl-small" }, icon("alert", 16),
          h("span", null, `Looks like “${clean(l.name, 60)}” already in ${vault} (${l.reasons.map((r) => clean(r, 40)).join(", ")}). Bringing this person in adds a second person; they are not combined.`)),
      );
    }
    if (!person.can_merge) {
      const why =
        person.outcome === "same"
          ? "Everything in the copy is already in this vault. Nothing to bring in."
          : person.outcome === "purged_here"
            ? "This person was purged from this vault earlier. A copy can never bring them back."
            : "This person is hidden in this vault, so the copy leaves them alone.";
      out.push(h("div", { class: "pl-card p-5 pl-muted" }, why));
      return out;
    }
    if (!choices.accepted.has(person.uuid)) {
      out.push(
        h("div", { class: "pl-note pl-note--tint flex items-center gap-3 pl-small" },
          h("span", { class: "flex-1" }, "This person is not ticked, so nothing below will be brought in."),
          button("quiet", "Tick this person", () => { choices.accepted.add(person.uuid); redraw(); })),
      );
    }
    if (person.additions.length > 0) {
      const shown = person.additions.slice(0, 60);
      out.push(
        h("section", { class: "pl-card flex flex-col gap-3 p-5" },
          h("div", { class: "flex items-center" }, h("h3", { class: "pl-heading flex-1" }, "Will be added"), h("span", { class: "pl-small pl-muted" }, String(person.additions.length))),
          shown.map((a) =>
            h("div", { class: "flex items-start gap-3" },
              h("span", { class: "font-semibold text-link" }, "+"),
              h("span", { class: "w-36 flex-none pl-md pl-muted break-anywhere" }, factLabel(a.kind, a.label)),
              h("span", { class: "min-w-0 flex-1 font-medium break-anywhere" }, clean(a.value, 300)),
              badge("grey", "1 source")),
          ),
          person.additions.length > shown.length ? h("p", { class: "pl-small pl-muted" }, `and ${person.additions.length - shown.length} more`) : null,
          h("p", { class: "pl-small pl-muted" }, `Each added fact is cited to a new source named after this copy (“${clean(p.source_vault, 60)}”).`)),
      );
    }
    for (const c of person.conflicts) out.push(conflictCard(person, c));
    return out;
  }

  function conflictCard(person: PersonView, c: Conflict): HTMLElement {
    const chosen = choices.picks.get(key(person.uuid, c.id));
    const opts: [PickName, string, string][] = [
      ["mine", "Keep mine", c.mine],
      ["theirs", "Use theirs", c.theirs],
    ];
    if (c.allows_both) opts.push(["both", "Keep both", "Their note is added as a second note."]);
    const group = h(
      "div",
      { class: "flex gap-3", role: "radiogroup", "aria-label": `${factLabel(c.kind, c.label)}: choose one` },
      opts.map(([pick, title, value]) =>
        h("button", {
          type: "button",
          class: "pl-choice min-w-0 flex-1",
          role: "radio",
          "aria-checked": chosen === pick ? "true" : "false",
          onClick: () => {
            choices.picks.set(key(person.uuid, c.id), pick);
            choices.accepted.add(person.uuid);
            redraw();
          },
        },
          h("span", { class: "pl-radio", "aria-hidden": "true" }),
          h("span", { class: "flex min-w-0 flex-col gap-0.5" }, h("span", { class: "pl-small font-semibold" }, title), h("span", { class: "break-anywhere" }, clean(value, 300)))),
      ),
    );
    const kind = c.kind === "note" ? `Note “${clean(c.label, 60)}” is different` : `${factLabel(c.kind, c.label)} is different`;
    return h(
      "section",
      { class: "pl-card flex flex-col gap-3 p-5" },
      h("div", { class: "flex items-center gap-2" }, h("h3", { class: "pl-heading flex-1" }, kind), chosen ? badge("blue", "Chosen") : badge("amber", "Choose one")),
      group,
      chosen ? null : h("p", { class: "pl-small pl-muted" }, "ProxyDossier cannot tell which side changed last, so there is no default."),
    );
  }

  async function doReview(): Promise<void> {
    const selection = {
      accepted: [...choices.accepted],
      picks: [...choices.picks.entries()].map(([k, pick]) => {
        const [person = "", conflict = "0"] = k.split("#");
        return { person, conflict: Number(conflict), pick };
      }),
    };
    try {
      const plan = await busy(review, "Building the plan…", () => merge.review(selection));
      showConfirm(p, plan);
    } catch (e) {
      report(e);
    }
  }

  const s = p.skipped;
  const leftOut = s.other_records + s.invalid + s.relationships + s.notes + s.attachments;
  const view = h(
    "div",
    { class: "flex h-full flex-col bg-bg" },
    h("header", { class: "flex items-center gap-4 border-b border-line bg-surface px-8 pt-6 pb-5" },
      h("div", { class: "min-w-0 flex-1" },
        h("h1", { class: "pl-title-lg" }, `Merge a vault copy into ${clean(vault, 64)}`),
        h("p", { class: "pl-md pl-muted truncate" }, `From ${clean(p.file_name, 80)}  ·  vault “${clean(p.source_vault, 60)}”  ·  file ${p.file_hash_short}`)),
      badge("blue", "Nothing is saved until you confirm")),
    h("div", { class: "flex flex-wrap items-center gap-2 px-8 pt-4" },
      h("span", { class: "pl-md font-medium" }, "In this copy:"),
      p.counts.new ? badge("blue", plural(p.counts.new, "new person", "new people")) : null,
      p.counts.changed ? badge("blue", plural(p.counts.changed, "person with changes", "people with changes")) : null,
      p.counts.same ? badge("grey", plural(p.counts.same, "already the same", "already the same")) : null,
      p.counts.purged_here + p.counts.hidden_here ? badge("grey", `${p.counts.purged_here + p.counts.hidden_here} blocked here`) : null,
      p.people.some((x) => x.lookalikes.length > 0) ? badge("amber", plural(p.people.filter((x) => x.lookalikes.length > 0).length, "lookalike", "lookalikes")) : null,
      leftOut ? h("span", { class: "pl-small pl-muted", title: "Records that are not people, items that failed the checks, relationships whose other end is missing, and notes that cannot be placed." }, `${leftOut} items left out`) : null),
    h("div", { class: "flex min-h-0 flex-1 gap-5 px-8 py-4" },
      h("section", { class: "pl-card flex w-[420px] flex-none flex-col gap-1.5 overflow-auto px-3 pt-4 pb-3" },
        h("div", { class: "flex items-center gap-2 px-2 pb-1.5" },
          h("h2", { class: "pl-heading flex-1" }, "People in this copy"),
          button("quiet", "Accept all", () => {
            for (const x of p.people) if (x.can_merge) choices.accepted.add(x.uuid);
            redraw();
          })),
        list,
        h("p", { class: "px-2 pt-2 pl-small pl-muted" }, "Tick a person to bring them in. Untick to leave them out. People who are the same, or were purged or hidden here, cannot be picked.")),
      detail),
    h("footer", { class: "flex items-center gap-3 border-t border-line bg-surface px-8 py-4" },
      h("span", { class: "pl-md pl-muted" }, `No undo yet. Make a backup of ${clean(vault, 40)} before you merge.`),
      button("quiet", `Back up ${clean(vault, 40)}…`, () => void backupNow()),
      h("span", { class: "flex-1" }),
      footerStatus,
      button("secondary", "Cancel", () => void cancelMerge()),
      review),
  );
  redraw();
  return view;
}

async function cancelMerge(): Promise<void> {
  try {
    await merge.cancel();
  } catch (e) {
    report(e);
  }
  state.proposal = null;
  go("main");
}

export async function backupNow(): Promise<void> {
  try {
    const done = await vaults.backup();
    if (!done) return;
    toast(done.synced_folder_warning ? "Backup saved. That folder looks cloud-synced; move it somewhere private." : "Backup saved.");
  } catch (e) {
    report(e);
  }
}

// ------------------------------------------------------------------ 17 confirm

function showConfirm(p: ProposalView, plan: PlanView): void {
  const vault = state.open?.label ?? "this vault";
  const t = plan.totals;
  const created = plan.people.filter((x) => x.created);
  const updated = plan.people.filter((x) => !x.created);
  const inPlan = new Set(plan.people.map((x) => x.uuid));
  const leftOut = p.people
    .filter((x) => !inPlan.has(x.uuid))
    .map((x) => {
      const why = x.can_merge ? "you left them out" : x.outcome === "same" ? "already the same" : x.outcome === "purged_here" ? "purged here" : "hidden here";
      return `${clean(x.name, 40)} (${why})`;
    });

  const summaryOf = (lines: string[]) => {
    const added = lines.filter((l) => l.trimStart().startsWith("+")).length;
    const replaced = lines.filter((l) => l.trimStart().startsWith("~")).length;
    const parts = [plural(added, "addition", "additions")];
    if (replaced) parts.push(`${replaced} replaced by your choice`);
    return parts.join(" · ");
  };

  const line = (k: string, v: string) =>
    h("div", { class: "flex gap-3" }, h("span", { class: "w-24 flex-none pl-md pl-muted" }, k), h("span", { class: "min-w-0 flex-1 pl-md font-semibold break-anywhere" }, v));

  const details = h(
    "div",
    { class: "pl-panel flex max-h-60 flex-col gap-2 overflow-auto p-4 pl-small", hidden: true },
    plan.people.map((x) =>
      h("div", null, h("div", { class: "font-semibold" }, `${x.created ? "+ person" : "~ person"} ${clean(x.name, 80)}`),
        x.lines.map((l) => h("div", { class: "pl-mono break-anywhere pl-muted" }, clean(l, 300))))),
    h("div", { class: "pl-xs pl-muted pt-1" }, `${t.aliases} aliases, ${t.fields} fields, ${t.tags} tags, ${t.notes} notes, ${t.relationships} relationships, ${t.attachments} attachments, ${t.person_fields} person fields; ${t.replaced} replaced by your choice. Plan ${plan.sha256.slice(0, 12)}.`),
  );
  const detailsBtn = button("quiet", "Show details", () => {
    details.hidden = !details.hidden;
    detailsBtn.textContent = details.hidden ? "Show details" : "Hide details";
  });
  const count = plan.people.length;
  const mergeBtn = button("primary", `Merge ${plural(count, "person", "people")}`, () => void doMerge());

  const close = showDialog(
    [
      dialogTitle("merge-confirm-title", `Merge into ${clean(vault, 40)}?`),
      h("p", { class: "pl-muted" }, `Merge ${plural(t.people_new, "new person", "new people")} and ${plural(t.people_changed, "existing person", "existing people")} into this vault.`),
      h("div", { class: "pl-panel flex flex-col gap-3 p-4" },
        created.length ? line("Adds", created.map((x) => `${clean(x.name, 40)}`).join(" · ")) : null,
        updated.length ? line("Updates", updated.map((x) => `${clean(x.name, 40)}: ${summaryOf(x.lines)}`).join(" · ")) : null,
        leftOut.length ? line("Leaves out", leftOut.join(" · ")) : null),
      plan.lookalikes.length
        ? h("div", { class: "pl-note pl-note--warn pl-small" },
            plan.lookalikes.map((l) => h("div", null, `${clean(l.person, 40)} looks like ${clean(l.looks_like, 40)} already here; they stay two people.`)))
        : null,
      h("p", { class: "pl-small pl-muted" }, `Each added fact is cited to “Vault copy · ${clean(p.source_vault, 40)}”.`),
      h("div", { class: "pl-note pl-note--warn flex items-center gap-3" },
        h("span", { class: "flex-1 pl-md font-medium" }, `No undo yet. Back up ${clean(vault, 40)} first if you might want to go back.`),
        button("quiet", `Back up ${clean(vault, 40)}…`, () => void backupNow())),
      details,
      h("div", { class: "flex items-center gap-3 pt-1" }, detailsBtn, h("span", { class: "flex-1" }), button("secondary", "Cancel", () => close()), mergeBtn),
    ],
    { labelledBy: "merge-confirm-title", width: 600 },
  );

  async function doMerge(): Promise<void> {
    try {
      const done = await busy(mergeBtn, "Merging…", () => merge.confirm(plan.sha256));
      close();
      state.proposal = null;
      await refreshOpen();
      go("main");
      toast(done.changed ? `Merged: ${plural(done.people_created, "person", "people")} added, ${plural(done.people_updated, "person", "people")} updated.` : "Nothing needed to change.");
    } catch (e) {
      close();
      if (e instanceof AppError && e.kind === "conflict") {
        toast("This vault changed since you reviewed the merge. Nothing was written; review it again.");
      } else {
        report(e);
      }
    }
  }
}
