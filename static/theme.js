const root = document.documentElement;
try {
  if (localStorage.getItem("tref-theme") === "light") {
    root.dataset.theme = "light";
  }
} catch {
  // The switch still works when browser storage is unavailable.
}

document.addEventListener("DOMContentLoaded", () => {
  const button = document.querySelector("[data-theme-toggle]");
  if (!button) return;

  function updateLabel() {
    button.textContent = root.dataset.theme === "light" ? "Dark mode" : "Light mode";
  }

  updateLabel();
  button.addEventListener("click", () => {
    root.dataset.theme = root.dataset.theme === "light" ? "dark" : "light";
    try {
      localStorage.setItem("tref-theme", root.dataset.theme);
    } catch {
      // Keep the current page usable without persistent storage.
    }
    updateLabel();
  });
});
