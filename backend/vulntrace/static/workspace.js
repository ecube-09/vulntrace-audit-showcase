// Mutations are explicit form submissions; the server remains the source of record.
document.addEventListener("submit", async (event) => {
  const form = event.target;
  if (!form.matches("#upload,[data-git-import],[data-action],[data-assess],[data-json],[data-review]")) return;
  event.preventDefault();
  const button = form.querySelector("button");
  const output = form.querySelector("output");
  button.disabled = true;
  output.textContent = form.dataset.progress || "Working…";
  try {
    let url = form.dataset.action;
    const options = {method: "POST"};
    if (form.hasAttribute("data-github")) {
      url += "?" + new URLSearchParams({url: form.elements.url.value.trim()});
      output.textContent = "Downloading repository…";
    } else if (form.hasAttribute("data-git-import")) {
      url = "/api/workspace/import-git";
      options.headers = {"Content-Type":"application/json"};
      options.body = JSON.stringify(Object.fromEntries(new FormData(form)));
    } else if (form.id === "upload") {
      const file = form.querySelector("[type=file]").files[0];
      if (!file) throw new Error("Choose a ZIP file.");
      const collection = form.elements.collection?.value ||
        file.name.replace(/\.zip$/i, "").replace(/[^a-zA-Z0-9_-]/g, "-").replace(/^[^a-zA-Z0-9]+/, "").slice(0, 64) || "source";
      url = `/api/archives/${encodeURIComponent(collection)}`;
      options.headers = {"Content-Type": "application/zip"};
      options.body = file;
    } else if (form.dataset.assess) {
      url = `/api/snapshots/${form.elements.base.value}/assess/${form.dataset.assess}`;
      options.headers = {"Content-Type": "application/json"};
      options.body = JSON.stringify({environment_digest: form.elements.env.value});
    } else if (form.hasAttribute("data-json") || form.hasAttribute("data-review")) {
      const fields = Object.fromEntries(new FormData(form));
      url = form.dataset.json;
      if ("expected_sequence" in fields) fields.expected_sequence = Number(fields.expected_sequence);
      if ("destination" in fields) {
        fields.dependency_id = Number(fields.dependency_id);
        if (fields.destination) {
          [fields.invariant_id, fields.version] = fields.destination.split(":").map(Number);
          delete fields.dependent_id;
        } else if (fields.dependent_id) {
          fields.dependent_id = Number(fields.dependent_id);
        } else throw new Error("Choose an invariant or enter a dependent component ID.");
        delete fields.destination;
      }
      if ("mapping" in fields) {
        const [id, sequence] = fields.mapping.split(":");
        url = `/api/mappings/${id}/reviews`;
        fields.expected_sequence = Number(sequence);
        delete fields.mapping;
      }
      options.headers = {"Content-Type": "application/json"};
      options.body = JSON.stringify(fields);
    }
    const response = await fetch(url, options);
    const data = await response.json();
    if (!response.ok) throw new Error(typeof data.detail === "string" ? data.detail : "Request rejected. Check the inputs.");
    if (form.hasAttribute("data-scan-upload")) {
      output.textContent = "Checking stored source…";
      const scan = await fetch(`/api/snapshots/${data.snapshot_id}/scans`, {method: "POST"});
      const result = await scan.json();
      if (!scan.ok) throw new Error(result.detail || "Rule scan did not complete.");
      location.assign(`/scans/${result.id}`);
    }
    else if (form.id === "upload" || form.hasAttribute("data-git-import")) location.assign(`/inspect/${data.snapshot_id}`);
    else if (form.dataset.return) {
      history.replaceState(null, "", form.dataset.return);
      location.reload();
    }
    else if (form.dataset.next) location.assign(form.dataset.next + data.id);
    else {
      location.hash = form.dataset.assess ? "evidence" : "graph";
      location.reload();
    }
  } catch (error) {
    output.textContent = error.message;
    button.disabled = false;
  }
});
