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
