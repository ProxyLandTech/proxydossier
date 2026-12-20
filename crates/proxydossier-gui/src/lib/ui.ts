// Small UI pieces built on the ProxyLand components (src/brand): Button (primary / secondary / quiet), Badge (blue / grey / amber), Avatar, Field.

import { clean, h, initials, type Child } from "./dom";

export type ButtonStyle = "primary" | "secondary" | "outline" | "quiet";

export function button(
  style: ButtonStyle,
  label: Child,
  onClick?: (ev: MouseEvent) => void,
  extra: { disabled?: boolean; block?: boolean; small?: boolean; type?: string; title?: string } = {},
): HTMLButtonElement {
  return h(
    "button",
    {
      type: extra.type ?? "button",
      class: `pl-btn pl-btn--${style}${extra.block ? " pl-btn--block" : ""}${extra.small ? " pl-btn--sm" : ""}`,
      disabled: extra.disabled === true,
      title: extra.title,
      onClick,
    },
    label,
  );
}

/** Put a button into a busy state while `work` runs; restores it afterwards. */
export async function busy<T>(btn: HTMLButtonElement, text: string, work: () => Promise<T>): Promise<T> {
  const before = Array.from(btn.childNodes);
  const wasDisabled = btn.disabled;
  btn.disabled = true;
  btn.replaceChildren(h("span", { class: "pl-spinner", "aria-hidden": "true" }), text);
  try {
    return await work();
  } finally {
    btn.replaceChildren(...before);
    btn.disabled = wasDisabled;
  }
}

export type Tone = "blue" | "grey" | "amber" | "white";

export function badge(tone: Tone, text: string): HTMLSpanElement {
  return h("span", { class: `pl-badge pl-badge--${tone}` }, text);
}

export function avatar(name: string, large = false): HTMLSpanElement {
  return h("span", { class: `pl-avatar${large ? " pl-avatar--lg" : ""}`, "aria-hidden": "true" }, initials(name));
}

/** A password field with its label and an error line underneath. */
export function secretField(label: string, id: string) {
  const input = h("input", {
    id,
    class: "pl-input",
    type: "password",
    autocomplete: "off",
    spellcheck: "false",
    autocapitalize: "off",
  });
  const error = h("div", { class: "pl-field-error", role: "alert", hidden: true });
  const labelEl = h("label", { class: "pl-label", for: id }, label);
  const wrap = h("div", null, labelEl, input, error);
  return {
    wrap,
    input,
    setLabel(text: string) {
      labelEl.textContent = text;
    },
    showError(message: string) {
      input.setAttribute("aria-invalid", "true");
      error.textContent = message;
      error.hidden = false;
    },
    clearError() {
      input.removeAttribute("aria-invalid");
      error.hidden = true;
    },
    /** Read and wipe the field. */
    take(): string {
      const v = input.value;
      input.value = "";
      return v;
    },
  };
}

export function textField(label: string, id: string, value = "") {
  const input = h("input", { id, class: "pl-input", type: "text", value, autocomplete: "off", spellcheck: "false" });
  const error = h("div", { class: "pl-field-error", role: "alert", hidden: true });
  const wrap = h("div", null, h("label", { class: "pl-label", for: id }, label), input, error);
  return {
    wrap,
    input,
    showError(message: string) {
      input.setAttribute("aria-invalid", "true");
      error.textContent = message;
      error.hidden = false;
    },
  };
}

// ------------------------------------------------------------------ dialogs

let openDialogs: { overlay: HTMLElement; onClose?: () => void; restore: Element | null }[] = [];

/** Show a modal dialog. Escape and the overlay close it unless `locked`. Returns a close function. */
export function showDialog(
  content: Child,
  opts: { width?: number; labelledBy?: string; onClose?: () => void; locked?: boolean } = {},
): () => void {
  const dialog = h(
    "div",
    {
      class: "pl-dialog",
      role: "dialog",
      "aria-modal": "true",
      "aria-labelledby": opts.labelledBy,
    },
    content,
  );
  dialog.style.maxWidth = `${opts.width ?? 520}px`;
  const overlay = h("div", { class: "pl-overlay" }, dialog);
  const entry = { overlay, onClose: opts.onClose, restore: document.activeElement };
  const close = () => {
    if (!overlay.isConnected) return;
    overlay.remove();
    openDialogs = openDialogs.filter((d) => d !== entry);
    if (entry.restore instanceof HTMLElement && entry.restore.isConnected) entry.restore.focus();
  };
  if (!opts.locked) {
    overlay.addEventListener("mousedown", (ev) => {
      if (ev.target === overlay) {
        close();
        opts.onClose?.();
      }
    });
  }
  overlay.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && !opts.locked) {
      ev.stopPropagation();
      close();
      opts.onClose?.();
    }
    if (ev.key === "Tab") trapFocus(dialog, ev);
  });
  document.body.appendChild(overlay);
  openDialogs.push(entry);
  const first = focusable(dialog)[0];
  first?.focus();
  return close;
}

export function dialogOpen(): boolean {
  return openDialogs.length > 0;
}

function focusable(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>("button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex='0']")).filter((el) => el.getClientRects().length > 0 && !el.closest("[hidden]"));
}

function trapFocus(container: HTMLElement, ev: KeyboardEvent): void {
  const items = focusable(container);
  if (items.length === 0) return;
  const first = items[0];
  const last = items[items.length - 1];
  if (ev.shiftKey && document.activeElement === first) {
    ev.preventDefault();
    last?.focus();
  } else if (!ev.shiftKey && document.activeElement === last) {
    ev.preventDefault();
    first?.focus();
  }
}

export function dialogTitle(id: string, text: string): HTMLHeadingElement {
  return h("h2", { id, class: "pl-title", style: undefined }, text);
}

export function actions(...children: Child[]): HTMLDivElement {
  return h("div", { class: "pl-dialog-actions flex items-center justify-end gap-3" }, children);
}

// ------------------------------------------------------------------ toast

let toastTimer: number | undefined;

export function toast(message: string): void {
  document.querySelector(".pl-toast")?.remove();
  const el = h("div", { class: "pl-toast", role: "status" }, clean(message, 200));
  document.body.appendChild(el);
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => el.remove(), 4000);
}
