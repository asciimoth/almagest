import { matchPreferredLocale, readLocaleCookie } from "./localization.js";

// Replaced with the locale subset by the desktop bundler. No fetch or daemon
// access is needed, and the desktop CSP remains unchanged.
declare const __ALMAGEST_RELOGIN_LOCALES__: { locale: string; name: string; panel: Record<string, string> }[];

let shown = false;

/** This dialog receives no endpoint, identity, or operating-system details. */
export function showReloginRequired(): void {
  if (shown) return;
  shown = true;
  let catalog: Record<string, string> = {};
  try {
    const locales = __ALMAGEST_RELOGIN_LOCALES__;
    const preferred = [readLocaleCookie(), localStorage.getItem("almagest.panel.locale.v1") ?? "", ...navigator.languages];
    const locale = matchPreferredLocale(locales, preferred) ?? "en";
    catalog = locales.find((entry) => entry.locale === locale)?.panel ?? {};
  } catch {
    // Built-in English remains available if browser storage is unavailable.
  }
  const dialog = document.createElement("dialog");
  dialog.className = "desktop-relogin";
  dialog.setAttribute("aria-labelledby", "desktop-relogin-title");
  dialog.setAttribute("aria-describedby", "desktop-relogin-message");
  const title = document.createElement("h2");
  title.id = "desktop-relogin-title";
  title.textContent = catalog["desktop.relogin.title"] ?? "Log out and log in again";
  const message = document.createElement("p");
  message.id = "desktop-relogin-message";
  message.textContent = catalog["desktop.relogin.message"] ?? "Your account appears to have access, but this login session does not have the new permissions. Save your work, log out of your desktop session, then log in again and open Almagest.";
  const close = document.createElement("button");
  close.textContent = catalog["action.close"] ?? "Close";
  close.addEventListener("click", () => dialog.close());
  dialog.addEventListener("close", () => dialog.remove());
  dialog.append(title, message, close);
  document.body.append(dialog);
  dialog.showModal();
}
