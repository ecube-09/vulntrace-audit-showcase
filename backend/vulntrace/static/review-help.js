(() => {
  const form = document.getElementById("review-help");
  const reply = document.getElementById("review-reply");
  const download = document.getElementById("review-download");
  const button = form.querySelector("button");
  function paragraph(text) {
    const p = document.createElement("p");
    p.textContent = text;
    reply.append(p);
  }
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const question = form.elements.question.value.trim();
    if (!question || button.disabled) return;
    button.disabled = true;
    download.hidden = true;
    if (download.href) URL.revokeObjectURL(download.href);
    reply.textContent = "Checking local guidance…";
    try {
      const response = await fetch("/api/findings/" + form.dataset.id + "/brief", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({question})
      });
      if (!response.ok) throw new Error();
      const brief = await response.json();
      const {finding, trace} = brief;
      reply.replaceChildren();
      if (String(finding.sequence) !== form.dataset.sequence) {
        paragraph("The decision has changed. Reload before reviewing.");
      }
      paragraph("Recorded decision • " + finding.status + " · " + brief.status_explanation);
      if (brief.missing_fields.length) paragraph("Missing metadata • " + brief.missing_fields.join(", "));
      paragraph("Question • " + question);
      paragraph("Suggested reading • " + brief.guidance);
      const engine = trace.mode === "local" ? trace.model : "Keyword fallback · model " + trace.mode;
      paragraph(engine + " · " + trace.elapsed_ms + " ms · " + (brief.topic || "no match"));
      const blob = new Blob([JSON.stringify({question, ...brief}, null, 2)], {type: "application/json"});
      download.href = URL.createObjectURL(blob);
      download.hidden = false;
    } catch {
      reply.textContent = "Could not load the brief. Your review is unchanged.";
    } finally {
      button.disabled = false;
    }
  });
})();
