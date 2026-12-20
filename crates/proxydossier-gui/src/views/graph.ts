// Local graph layout and navigation. The core supplies the bounded, authorized neighborhood.
import { report } from "../app";
import { clean, h, plural } from "../lib/dom";
import { graphEdit, people, type GraphNode, type GraphReview, type ProfileView, type RelationshipGraph } from "../lib/ipc";
import { actions, busy, button, dialogTitle, showDialog, textField, toast } from "../lib/ui";
import { openPerson, pv, reloadAfterSave } from "./people";

const NS = "http://www.w3.org/2000/svg";
const KINDS: Record<string, string> = { person: "Person", organization: "Organization", place: "Place", account: "Account" };
function svg<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number>): SVGElementTagNameMap[K] {
  const el = document.createElementNS(NS, tag);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, String(value));
  return el;
}

function diagram(graph: RelationshipGraph, choose: (node: GraphNode) => void): HTMLElement {
  const levels = new Map<number, GraphNode[]>();
  for (const n of graph.nodes) {
    const group = levels.get(n.depth) ?? [];
    group.push(n);
    levels.set(n.depth, group);
  }
  const width = Math.max(480, levels.size * 210);
  const height = Math.max(240, Math.max(...Array.from(levels.values(), (g) => g.length)) * 64 + 32);
  const positions = new Map<string, { x: number; y: number }>();
  for (const [level, group] of levels) {
    group.forEach((n, i) => positions.set(n.uuid, { x: 105 + level * 210, y: height / 2 + (i - (group.length - 1) / 2) * 64 }));
  }
  const drawing = svg("svg", { width, height, viewBox: `0 0 ${width} ${height}`, role: "img", "aria-label": "Relationship graph. Use the list below for accessible navigation." });
  const defs = svg("defs", {});
  const marker = svg("marker", { id: "relationship-arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" });
  marker.append(svg("path", { d: "M 0 0 L 10 5 L 0 10 z", class: "graph-arrow" }));
  defs.append(marker);
  drawing.append(defs);
  for (const e of graph.edges) {
    const a = positions.get(e.from);
    const b = positions.get(e.to);
    if (!a || !b) continue;
    const dx = b.x - a.x, dy = b.y - a.y;
    const ratio = Math.min(dx === 0 ? Infinity : 88 / Math.abs(dx), dy === 0 ? Infinity : 24 / Math.abs(dy));
    const line = svg("line", { x1: a.x + dx * ratio, y1: a.y + dy * ratio, x2: b.x - dx * ratio, y2: b.y - dy * ratio, class: "graph-edge" });
    if (!e.symmetric) line.setAttribute("marker-end", "url(#relationship-arrow)");
    const title = svg("title", {});
    title.textContent = clean(e.label, 80);
    line.append(title);
    drawing.append(line);
  }
  for (const n of graph.nodes) {
    const pos = positions.get(n.uuid);
    if (!pos) continue;
    const group = svg("g", { transform: `translate(${pos.x},${pos.y})`, class: n.uuid === graph.root ? "graph-node graph-root" : "graph-node" });
    group.append(svg("rect", { x: -88, y: -24, width: 176, height: 48, rx: 10 }));
    const name = svg("text", { y: -3, "text-anchor": "middle", class: "graph-name" });
    name.textContent = clean(n.name, 22);
    const type = svg("text", { y: 14, "text-anchor": "middle", class: "graph-kind" });
    type.textContent = KINDS[n.kind] ?? "Entity";
    const title = svg("title", {});
    title.textContent = clean(n.name, 120);
    group.append(name, type, title);
    group.addEventListener("click", () => choose(n));
    drawing.append(group);
  }
  return h("div", { class: "graph-canvas", tabindex: "0" }, drawing);
}

export function renderGraph(profile: ProfileView): HTMLElement {
  if (profile.deleted) return h("div", { class: "card pl-small pl-muted" }, "Restore this person to explore their relationship graph.");
  let root = pv.graphRoot ?? profile.uuid;
  let request = 0;
  const depth = h("select", { class: "pl-input", "aria-label": "Relationship depth" },
    h("option", { value: "1" }, "Direct relationships"),
    h("option", { value: "2" }, "Two steps"),
    h("option", { value: "3" }, "Three steps"));
  const content = h("div", { class: "flex flex-col gap-3", "aria-live": "polite" });
  const heading = h("div", { class: "card-title" }, "Relationship graph");
  const reset = button("outline", "Back to profile person", () => { root = profile.uuid; pv.graphRoot = null; void load(); });
  const controls = h("div", { class: "flex flex-wrap gap-2" }, button("outline", "Find an entity", () => picker(false)), button("primary", "+ Add relationship", () => picker(true)), reset);
  const card = h("section", { class: "card flex flex-col gap-3" },
    h("div", { class: "flex flex-wrap items-center justify-between gap-2" }, heading, depth), controls, content);

  function choose(n: GraphNode): void {
    root = n.uuid;
    pv.graphRoot = root;
    void load();
  }
  async function load(): Promise<void> {
    const seq = ++request;
    content.replaceChildren(h("p", { class: "pl-small pl-muted" }, "Reading relationships…"));
    try {
      const graph = await people.graph(root, Number(depth.value));
      if (seq !== request || !card.isConnected) return;
      const nodes = new Map(graph.nodes.map((n) => [n.uuid, n]));
      const focus = nodes.get(graph.root);
      heading.textContent = focus ? clean(focus.name, 120) : "Relationship graph";
      reset.hidden = root === profile.uuid;
      const open = focus?.kind === "person" && focus.uuid !== profile.uuid
        ? button("outline", "Open profile", () => void openPerson(focus.uuid, true)) : null;
      const rows = graph.edges.map((e) => {
        const a = nodes.get(e.from), b = nodes.get(e.to);
        if (!a || !b) return null;
        return h("div", { class: "graph-relation" },
          h("button", { type: "button", class: "link-btn", onClick: () => choose(a) }, clean(a.name, 100)),
          h("span", { class: "pl-small pl-muted" }, `${clean(e.label, 80)} ${e.symmetric ? "↔" : "→"}`),
          h("button", { type: "button", class: "link-btn", onClick: () => choose(b) }, clean(b.name, 100)),
          e.description ? h("div", { class: "graph-relation-detail pl-small" }, clean(e.description, 200)) : null,
          h("div", { class: "graph-relation-detail flex items-center justify-between gap-2 pl-xs pl-muted" }, h("span", null, [e.valid_from, e.valid_to].filter(Boolean).map((d) => clean(d!, 16)).join(" – "), e.source_count ? ` · ${plural(e.source_count, "source", "sources")}` : ""), e.from===root || e.to===root ? button("quiet", "Remove", () => void remove(e.uuid), {small:true}) : null));
      }).filter((n): n is HTMLDivElement => n !== null);
      content.replaceChildren(
        h("div", { class: "flex flex-wrap items-center justify-between gap-2" }, h("span", { class: "pl-small pl-muted" }, `${plural(graph.nodes.length, "entity", "entities")} · ${plural(graph.edges.length, "relationship", "relationships")}`), open),
        ...(graph.truncated ? [h("p", { class: "pl-note pl-note--warn pl-small" }, "This neighborhood is large. Select a node or reduce the depth to see more detail.")] : []),
        diagram(graph, choose),
        ...(rows.length ? [h("h3", { class: "card-title" }, "Relationships"), ...rows] : [h("p", { class: "pl-small pl-muted" }, "No relationships at this depth.")]),
      );
    } catch (e) {
      if (seq !== request || !card.isConnected) return;
      content.replaceChildren(h("p", { class: "pl-small pl-muted" }, "The graph could not be read."));
      report(e);
    }
  }
  async function remove(edge:string):Promise<void>{try{review(await graphEdit.unlinkReview(root,edge));}catch(e){report(e);}}

  function review(plan:GraphReview):void{
    if(!card.isConnected){void graphEdit.cancel();return;}
    const submit=button("primary",plan.removing?"Remove relationship":"Save relationship",()=>void apply());
    const close=showDialog([dialogTitle("graph-review",plan.removing?"Remove relationship?":"Review relationship"),
      h("div",{class:"change-box pl-md"},`${clean(plan.subject,100)} · ${clean(plan.relationship,80)} · ${clean(plan.other,100)}`),
      plan.description?h("p",{class:"pl-small break-anywhere"},clean(plan.description,5000)):null,
      plan.removing && plan.source_count?h("p",{class:"pl-small pl-muted"},`${plural(plan.source_count,"source citation","source citations")} will be disconnected from this relationship.`):null,
      plan.creates_entity?h("p",{class:"pl-small pl-muted"},`Creates a new ${KINDS[plan.kind]?.toLowerCase()??"entity"} and connects it to this graph.`):null,
      actions(button("secondary","Cancel",()=>close()),submit)],{labelledBy:"graph-review",onClose:()=>void graphEdit.cancel().catch(report)});
    async function apply(){try{await busy(submit,"Saving…",()=>graphEdit.confirm(plan.plan_sha256));close();if(card.isConnected){await reloadAfterSave(profile.uuid);}toast("Relationship saved.");}catch(e){close();report(e);}}
  }

  function picker(link: boolean):void {
    const query=textField("Find an existing entity","graph-search");
    const list=h("div",{class:"flex flex-col gap-1 max-h-56 overflow-auto"});
    const name=textField("New entity name","graph-name");
    const kind=h("select",{class:"pl-input","aria-label":"New entity type"},...Object.entries(KINDS).filter(([k])=>k!=="person").map(([k,v])=>h("option",{value:k},v)));
    const relationship=h("select",{class:"pl-input","aria-label":"Relationship type"},...profile.relationship_types.map(([key,label])=>h("option",{value:key},clean(label,80))));
    const description=textField("Description (optional)","graph-description");
    let selected:GraphNode|null=null;let seq=0;
    const chosen=h("div",{class:"pl-small pl-muted"},"Choose an existing entity or enter a new one.");
    const submit=button("primary","Review relationship",()=>void prepare());
    const close=showDialog([dialogTitle("graph-picker",link?"Add relationship":"Find an entity"),query.wrap,list,
      ...(link?[chosen,h("div",{class:"flex flex-col gap-2"},name.wrap,kind,h("label",{class:"pl-label"},"Relationship"),relationship,description.wrap),actions(button("secondary","Cancel",()=>close()),submit)]:[actions(button("secondary","Close",()=>close()))])],{labelledBy:"graph-picker"});
    async function find(){const at=++seq;try{const nodes=await graphEdit.find(query.input.value);if(at!==seq||!list.isConnected)return;list.replaceChildren(...nodes.filter(n=>!link||n.uuid!==root).map(n=>button("quiet",`${clean(n.name,80)} · ${KINDS[n.kind]??"Entity"}`,()=>{if(!link){close();choose(n);}else{selected=n;name.input.value="";chosen.textContent=`Selected: ${clean(n.name,100)}`;}})));}catch(e){report(e);}}
    query.input.addEventListener("input",()=>void find());name.input.addEventListener("input",()=>{selected=null;chosen.textContent="Creating a new entity.";});void find();
    async function prepare(){try{const plan=await busy(submit,"Reviewing…",()=>graphEdit.linkReview({root,existing:selected?.uuid??null,kind:kind.value,name:name.input.value,edge_type:relationship.value,description:description.input.value||null}));close();review(plan);}catch(e){report(e);}}
  }
  depth.addEventListener("change", () => void load());
  reset.hidden = true;
  void load();
  return card;
}
