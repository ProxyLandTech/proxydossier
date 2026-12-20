// Tiny DOM helpers. Text is always set as text (createTextNode / textContent), never parsed as
// markup, so nothing read from a vault or a received file can run in the page. A test in
// src-tauri/src/lib.rs fails the build if markup-parsing APIs appear anywhere in this front end.

export type Child = Node | string | number | null | undefined | false | Child[];

export interface Props {
  class?: string;
  [key: string]: unknown;
}

// Control characters and bidirectional overrides can make text look like something else. They
// are removed from anything shown; tabs and line breaks become spaces.
const UNSAFE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;

/** Text that came from a vault or a received file, made safe and short enough to show. */
export function clean(value: string, max = 400): string {
  const one = value.replace(/[\t\r\n]+/g, " ").replace(UNSAFE, "");
  const chars = Array.from(one);
  return chars.length > max ? `${chars.slice(0, max - 1).join("")}…` : one;
}

function append(el: Element, child: Child): void {
  if (child === null || child === undefined || child === false) return;
  if (Array.isArray(child)) {
    for (const c of child) append(el, c);
    return;
  }
  if (child instanceof Node) {
    el.appendChild(child);
    return;
  }
  el.appendChild(document.createTextNode(String(child)));
}

/** Create an element. `onX` props become listeners; booleans become properties; the rest attributes. */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props?: Props | null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props) {
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "class") {
        el.className = String(value);
      } else if (key.startsWith("on") && typeof value === "function") {
        el.addEventListener(key.slice(2).toLowerCase(), value as EventListener);
      } else if (value === true) {
        if (key in el) (el as unknown as Record<string, unknown>)[key] = true;
        else el.setAttribute(key, "");
      } else if (key === "value" && "value" in el) {
        (el as HTMLInputElement).value = String(value);
      } else {
        el.setAttribute(key, String(value));
      }
    }
  }
  for (const c of children) append(el, c);
  return el;
}

/** Up to two initials from a display name. */
export function initials(name: string): string {
  const words = clean(name, 80).trim().split(/\s+/).filter(Boolean);
  const first = words[0]?.[0] ?? "?";
  const last = words.length > 1 ? (words[words.length - 1]?.[0] ?? "") : "";
  return (first + last).toUpperCase();
}

export function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/**
 * A fact's name in plain English. Person field names arrive as `given_name`; show "Given name".
 * Only names made of lowercase letters, digits and underscores are reworded. Anything else (a note
 * title, for example, which the person wrote) is shown as it is.
 */
export function factLabel(kind: string, label: string): string {
  if (kind === "note" || !/^[a-z][a-z0-9_]*$/.test(label)) return clean(label, 60);
  const words = label.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}
