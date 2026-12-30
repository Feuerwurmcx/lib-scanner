// A choice that carries data-* attributes fills the fields of those names.
for (const select of document.querySelectorAll("select[data-prefill]")) {
  select.addEventListener("change", () => {
    for (const [name, value] of Object.entries(select.selectedOptions[0].dataset)) {
      select.form.elements[name].value = value;
    }
  });
}

// Asks a running job for its state every two seconds. Once it is over the page is
// reloaded, unless a form field was changed: then a link offers that instead.

// Taken at load (the script is deferred), compared when the job is over.
const fields = () => JSON.stringify(Array.from(
  document.querySelectorAll("input, select, textarea"),
  (field) => field.type === "checkbox" || field.type === "radio" ? field.checked : field.value));
const atLoad = fields();

for (const box of document.querySelectorAll("[data-job-url]")) {
  const progress = box.querySelector("[data-job-progress]");
  const over = () => {
    if (fields() === atLoad) {
      location.reload(); // keeps the query, such as ?tag=
      return;
    }
    box.querySelector("[data-job-title]").textContent = "Vorgang beendet";
    box.querySelector(".bar").hidden = true;
    box.querySelector("[data-job-reload]").hidden = false;
  };
  const ask = async () => {
    try {
      const response = await fetch(box.dataset.jobUrl, {cache: "no-store"});
      if (response.ok) {
        const job = await response.json();
        progress.textContent = job.progress;
        if (job.status !== "laeuft") {
          over();
          return;
        }
      }
    } catch (error) {
      // the server is gone for the moment: ask again
    }
    setTimeout(ask, 2000);
  };
  setTimeout(ask, 2000);
}

// Findings: the rows of a package fold, a package ticks its findings, and the bar
// for closing shows what the ticked ones allow. Without this script all is open.
const bar = document.getElementById("close");
if (bar) {
  const groups = Array.from(document.querySelectorAll("table.findings tbody"));
  const boxes = Array.from(document.querySelectorAll('input[name="finding"]'));
  const reasons = Array.from(bar.querySelectorAll('input[name="grund"]'));
  const comment = document.getElementById("close-comment");
  const locked = document.getElementById("close-locked");
  const list = document.getElementById("close-locks");
  const go = document.getElementById("close-go");
  const message = document.getElementById("close-msg");
  const hint = message.textContent;
  // A refused form comes back with its ticks, reason and comment.
  const restored = reasons.find((radio) => radio.checked);
  let chosen = restored ? restored.value : "";   // the reason the user picked, "" if none
  let sending = false;                           // the form is on its way

  const suggestion = () => {
    const lines = reasons[0].checked
      ? boxes.filter((box) => box.checked).map((box) => box.dataset.suggestion) : [];
    return [...new Set(lines.filter(Boolean))].join("\n");
  };
  // Is the comment the user's own? A suggestion that came back must still follow the ticks.
  let typed = !["", suggestion()].includes(comment.value.trim());

  // What the box of a package stands for; one whose result is unknown cannot be ticked.
  const boxesOf = (group) => Array.from(
    group.querySelectorAll('input[name="finding"]')).filter((box) => !box.disabled);

  const plural = (n, one, many) => n === 1 ? "1 " + one : n + " " + many;

  const update = () => {
    const ticked = boxes.filter((box) => box.checked);
    let packages = 0;
    for (const group of groups) {
      const all = group.querySelector("input[data-package]");
      if (!all) continue;
      const own = boxesOf(group);
      const n = own.filter((box) => box.checked).length;
      all.checked = n > 0 && n === own.length;
      all.indeterminate = n > 0 && n < own.length;
      all.closest("tr").classList.toggle("sel", n > 0);
      if (n) packages += 1;
    }
    bar.hidden = !ticked.length;
    // a text about one package must never be sent for another
    if (!ticked.length) {
      chosen = "";
      typed = false;
    }

    const locks = ticked.filter((box) => box.dataset.lock);
    list.replaceChildren(...locks.map((box) => {
      const item = document.createElement("li");
      item.textContent = box.dataset.label + ": " + box.dataset.lock;
      return item;
    }));
    locked.hidden = list.hidden = !locks.length;
    const fixed = reasons[0];
    fixed.disabled = locks.length > 0;
    const wanted = chosen || "Behoben";
    for (const radio of reasons) radio.checked = !radio.disabled && radio.value === wanted && ticked.length > 0;

    if (!typed) comment.value = suggestion();
    document.getElementById("close-count").textContent = ticked.length
      ? plural(ticked.length, "Finding", "Findings") + " aus " + plural(packages, "Zeile", "Zeilen")
      : "";
    go.textContent = plural(ticked.length, "Finding", "Findings") + " schließen";
    ready();
  };

  // Only a help: the server decides again, with the state of that moment.
  const ready = () => {
    const missing = !reasons.some((radio) => radio.checked) ? "Wähle einen Grund."
      : !comment.value.trim() ? "Schreib einen Kommentar." : "";
    message.textContent = missing || hint;
    go.disabled = sending || missing !== "" || !boxes.some((box) => box.checked);
    // the bar stays at the bottom: what gets the keyboard focus must scroll clear of it
    document.documentElement.style.scrollPaddingBottom =
      bar.hidden ? "" : bar.offsetHeight + 24 + "px";
  };

  for (const group of groups) {
    const button = group.querySelector("button.exp");
    if (!button) continue;
    const rows = group.querySelectorAll("tr.fi");
    const show = (open) => {
      button.setAttribute("aria-expanded", open);
      for (const row of rows) row.hidden = !open;
    };
    button.disabled = false;
    group.querySelector("input[data-package]").disabled = !boxesOf(group).length;
    button.addEventListener("click", () => show(button.getAttribute("aria-expanded") !== "true"));
    show(group.querySelector('input[name="finding"]:checked') !== null);
  }
  document.addEventListener("change", (event) => {
    const target = event.target;
    if (target.matches("input[data-package]")) {
      for (const box of boxesOf(target.closest("tbody"))) box.checked = target.checked;
    } else if (target.name === "grund") {
      chosen = target.value;
    } else if (target.name !== "finding") {
      return;
    }
    update();
  });
  comment.addEventListener("input", () => {
    typed = comment.value.trim() !== "";
    ready();
  });

  // Ask before ticks or an own comment are lost: a tab, another report, a new
  // check. Not when the form that holds the bar is sent.
  document.addEventListener("submit", (event) => {
    if (!event.target.contains(bar)) return;
    if (sending) event.preventDefault(); // a second click while the first is on its way
    sending = true;
    ready();
  });
  window.addEventListener("pageshow", (event) => {
    if (!event.persisted) return; // back in the history, to the page as it was left
    sending = false;
    ready();
  });
  window.addEventListener("beforeunload", (event) => {
    if (!sending && (typed || boxes.some((box) => box.checked))) {
      event.preventDefault();
      event.returnValue = "";
    }
  });

  update();
}
