// Asks a running job for its state every two seconds and reloads the page once it is over.
for (const box of document.querySelectorAll("[data-job-url]")) {
  const progress = box.querySelector("[data-job-progress]");
  const ask = async () => {
    try {
      const response = await fetch(box.dataset.jobUrl, {cache: "no-store"});
      if (response.ok) {
        const job = await response.json();
        progress.textContent = job.progress;
        if (job.status !== "laeuft") {
          location.assign(box.dataset.jobDone);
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
