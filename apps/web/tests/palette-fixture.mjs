import { mountPalette, workspaceRoutes } from "../src/shell/command-palette.mjs";

const heading = document.querySelector("h1");
// Fixture only: emulate a host that decides which commands to expose.
const restricted = new URLSearchParams(location.search).has("restricted");
const available = workspaceRoutes.filter(route => !restricted || route.path !== "/api-keys");
const routes = new Map(available.map(({ path, name }) => [path, name]));

function showRoute({ focus = false } = {}) {
  heading.textContent = routes.get(location.pathname) ?? "Route unavailable";
  if (focus) heading.focus();
}

mountPalette({
  dialog: document.querySelector("dialog"),
  trigger: document.querySelector("#show-palette"),
  visiblePaths: routes.keys(),
  navigate(path) {
    if (!routes.has(path)) return;
    if (location.pathname !== path) history.pushState(null, "", path + location.search);
    showRoute({ focus: true });
  },
});
window.addEventListener("popstate", () => showRoute());
showRoute();
