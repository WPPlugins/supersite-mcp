(() => {
  "use strict";
  const guide = document.querySelector(".wprc-connections .wprc-guide");
  if (!guide) return;
  const enabled = guide.dataset.enabled === "1";
  const connected = guide.dataset.connected === "1";
  const key = "wprc-setup:" + location.pathname;
  const steps = guide.querySelectorAll(".wprc-scene");
  const rail = guide.querySelector(".wprc-steps");
  const start = document.querySelector(".wprc-connections [data-start]");
  const feedback = guide.querySelector(".wprc-feedback");
  let app = "";

  // Only remember the selected instruction sheet for one same-tab form redirect.
  function remember() {
    try {
      sessionStorage.setItem(key, app);
    } catch (_) {
      /* Optional storage. */
    }
  }
  function show(number, focus = true) {
    guide.hidden = false;
    const notice = document.querySelector(
      ".wprc-connections [data-check-result]",
    );
    if (notice && focus) notice.hidden = true;
    const current = guide.querySelector('[data-step="' + number + '"]');
    steps.forEach((step) => {
      step.hidden = step !== current;
    });
    rail.querySelectorAll("span").forEach((label, i) => {
      label.classList.toggle("is-done", i + 1 < number);
      if (i + 1 === number) label.setAttribute("aria-current", "step");
      else label.removeAttribute("aria-current");
    });
    guide.querySelectorAll("[data-instructions]").forEach((panel) => {
      panel.hidden = panel.dataset.instructions !== app;
    });
    if (enabled) {
      guide.querySelector("[data-client]").textContent =
        app === "claude" ? "Claude." : "Codex.";
      feedback.textContent = "";
    }
    if (focus) {
      current.querySelector("h2").focus({ preventScroll: true });
      guide.scrollIntoView({ block: "nearest" });
    }
  }
  guide.querySelectorAll("[data-app]").forEach((choice) => {
    choice.addEventListener("click", (e) => {
      e.preventDefault();
      app = choice.dataset.app;
      show(2);
    });
  });
  guide.querySelectorAll("[data-to]").forEach((button) => {
    button.hidden = false;
    button.addEventListener("click", () => show(Number(button.dataset.to)));
  });
  guide.querySelectorAll("[data-enable],[data-check]").forEach((control) => {
    control.addEventListener("click", remember);
  });
  guide.querySelectorAll("[data-copy]").forEach((button) => {
    button.hidden = false;
    button.addEventListener("click", async () => {
      const field = document.getElementById(button.dataset.copy);
      try {
        await navigator.clipboard.writeText(field.value || field.textContent);
        feedback.textContent = field.value
          ? "Server URL copied."
          : "Command copied.";
      } catch (_) {
        if (field.select) {
          field.focus();
          field.select();
        } else {
          const range = document.createRange();
          range.selectNodeContents(field);
          const selection = window.getSelection();
          selection.removeAllRanges();
          selection.addRange(range);
        }
        feedback.textContent =
          "Use your device’s Copy command to copy the selected text.";
      }
    });
  });
  if (start) {
    start.addEventListener("click", (e) => {
      e.preventDefault();
      show(1);
    });
    guide.querySelector("[data-close]").addEventListener("click", () => {
      guide.hidden = true;
      start.focus();
    });
  }
  let saved;
  try {
    saved = sessionStorage.getItem(key);
    sessionStorage.removeItem(key);
  } catch (_) {
    /* The app picker also works with storage blocked. */
  }
  if (saved === "claude" || saved === "codex") app = saved;
  rail.hidden = false;
  guide.classList.add("is-guided");
  if (connected && location.hash !== "#setup") guide.hidden = true;
  else
    show(enabled && app ? (guide.dataset.checking === "1" ? 4 : 3) : 1, false);
})();
