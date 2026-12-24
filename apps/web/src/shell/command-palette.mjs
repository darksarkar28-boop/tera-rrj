export const workspaceRoutes = Object.freeze([
  Object.freeze({ path: "/workbench", name: "Workbench", keywords: "OCR PDF document" }),
  Object.freeze({ path: "/schemas", name: "Schemas", keywords: "extraction JSON fields" }),
  Object.freeze({ path: "/review", name: "Review", keywords: "queue corrections" }),
  Object.freeze({ path: "/benchmarks", name: "Benchmarks", keywords: "accuracy performance metrics" }),
  Object.freeze({ path: "/api-keys", name: "API keys", keywords: "credentials tokens" }),
]);

// The host supplies visible paths and handles navigation. This is not an auth guard.
export function mountPalette({ dialog, trigger, visiblePaths, navigate }) {
  const search = dialog.querySelector("input");
  const result = dialog.querySelector("ul");
  const status = dialog.querySelector("[role=status]");
  const allowed = new Set(visiblePaths);
  const routes = workspaceRoutes.filter(({ path }) => allowed.has(path));
  const listeners = new AbortController();
  const { signal } = listeners;
  let opener;
  let buttons = [];

  function closeTo(path) {
    dialog.close();
    navigate(path);
  }

  function render() {
    const words = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const found = routes.filter(({ path, name, keywords }) =>
      words.every(word => `${path} ${name} ${keywords}`.toLowerCase().includes(word)));
    buttons = found.map(({ path, name }) => {
      const item = document.createElement("li");
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = name;
      button.dataset.path = path;
      item.append(button);
      return button;
    });
    result.replaceChildren(...buttons.map(button => button.parentElement));
    status.textContent = found.length ? `${found.length} routes available` : "No matching routes";
  }

  function open() {
    if (dialog.open || document.querySelector("dialog:modal")) return;
    opener = document.activeElement;
    search.value = "";
    render();
    dialog.showModal();
    search.focus();
  }

  trigger.addEventListener("click", open, { signal });
  search.addEventListener("input", render, { signal });
  result.addEventListener("click", event => {
    const button = event.target.closest("button");
    if (buttons.includes(button)) closeTo(button.dataset.path);
  }, { signal });
  dialog.addEventListener("close", () => {
    if (dialog.contains(document.activeElement) || document.activeElement === document.body) {
      (opener?.isConnected ? opener : trigger).focus();
    }
  }, { signal });
  dialog.addEventListener("keydown", event => {
    if (event.isComposing) return;
    // Native search inputs otherwise consume the first Escape to clear text.
    if (event.key === "Escape") {
      event.preventDefault();
      dialog.close();
      return;
    }
    if (event.key === "Enter" && document.activeElement === search && buttons.length) {
      event.preventDefault();
      buttons[0].click();
      return;
    }
    if (!["ArrowDown", "ArrowUp"].includes(event.key) || !buttons.length) return;
    const current = buttons.indexOf(document.activeElement);
    if (current < 0 && document.activeElement !== search) return;
    event.preventDefault();
    if (event.key === "ArrowDown") {
      buttons[(current + 1) % buttons.length].focus();
    } else if (current === 0) {
      search.focus();
    } else {
      buttons[current < 0 ? buttons.length - 1 : current - 1].focus();
    }
  }, { signal });
  document.addEventListener("keydown", event => {
    if (event.defaultPrevented || event.isComposing || event.repeat || !routes.length ||
        event.altKey || event.shiftKey || event.ctrlKey === event.metaKey ||
        event.key.toLowerCase() !== "k" || document.querySelector("dialog:modal")) return;
    event.preventDefault();
    open();
  }, { signal });

  return () => {
    if (dialog.open) dialog.close();
    listeners.abort();
  };
}
