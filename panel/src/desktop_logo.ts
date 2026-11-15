import { rememberDesktopSurface } from "./desktop_route_memory.js";

/** Return to the panel and reload the single desktop window, including from docs. */
export function setupDesktopLogo(document: Document, window: Window, panelHref: string): void {
  const logo = document.querySelector<HTMLAnchorElement>(".header-logo-link");
  if (!logo) return;
  logo.href = panelHref;
  logo.removeAttribute("target");
  const activate = (event: MouseEvent): void => {
    if (event.type === "auxclick" && event.button !== 1) return;
    event.preventDefault();
    const main = window.top ?? window;
    rememberDesktopSurface(main.localStorage, "panel");
    // Set the URL before reloading so a fragment-only change also reloads,
    // and documentation cannot load a second panel inside its frame.
    main.history.replaceState(null, "", logo.href);
    main.location.reload();
  };
  logo.addEventListener("click", activate);
  logo.addEventListener("auxclick", activate);
}
