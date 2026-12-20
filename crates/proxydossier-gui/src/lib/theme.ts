// Light or dark look. Light is the default. The choice is a display setting
// only: it is kept in this window's local storage and holds nothing from any vault.

export type Theme = "light" | "dark";

const KEY = "proxydossier.theme";

function stored(): Theme {
  try {
    return window.localStorage.getItem(KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

export function currentTheme(): Theme {
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

export function applyTheme(theme: Theme = stored()): void {
  if (theme === "dark") document.documentElement.dataset.theme = "dark";
  else delete document.documentElement.dataset.theme;
}

export function toggleTheme(): Theme {
  const next: Theme = currentTheme() === "dark" ? "light" : "dark";
  applyTheme(next);
  try {
    window.localStorage.setItem(KEY, next);
  } catch {
    // Storage can be unavailable; the look still changes for this session.
  }
  return next;
}
