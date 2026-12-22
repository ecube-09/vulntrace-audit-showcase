(() => {
  const key = "vulntrace.theme";
  const root = document.documentElement;

  function apply(light) {
    root.dataset.theme = light ? "light" : "dark";
    document.querySelector('meta[name="theme-color"]').content = light ? "#f6f8fa" : "#0d1117";
    document.querySelectorAll(".theme-switch").forEach(button => {
      button.setAttribute("aria-checked", String(light));
    });
  }

  // Restore the palette before the first paint, including on server-rendered pages.
  try {
    apply(localStorage.getItem(key) === "light");
  } catch {
    apply(false);
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".theme-switch").forEach(button => {
      button.setAttribute("aria-checked", String(root.dataset.theme === "light"));
      button.hidden = false;
      button.addEventListener("click", () => {
        apply(root.dataset.theme !== "light");
        try {
          localStorage.setItem(key, root.dataset.theme);
        } catch {
          // The switch still works for this page when storage is disabled.
        }
      });
    });
  });

  window.addEventListener("storage", event => {
    if (event.key === key || event.key === null) apply(event.newValue === "light");
  });
})();
