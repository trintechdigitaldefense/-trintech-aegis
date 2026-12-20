const statusTitle = document.querySelector("#status-title");
const statusMessage = document.querySelector("#status-message");
const statusPanel = document.querySelector("#status-panel");
const workspace = document.querySelector("#workspace");
const taskList = document.querySelector("#task-list");
const taskCount = document.querySelector("#task-count");
const form = document.querySelector("#task-form");
const formMessage = document.querySelector("#form-message");
const leadForm = document.querySelector("#lead-form");
const leadMessage = document.querySelector("#lead-message");
const leadList = document.querySelector("#lead-list");
const leadCount = document.querySelector("#lead-count");
const approvalForm = document.querySelector("#approval-form");
const approvalMessage = document.querySelector("#approval-message");
const approvalList = document.querySelector("#approval-list");
const approvalCount = document.querySelector("#approval-count");

function showAccessError(title, message) {
  statusTitle.textContent = title;
  statusMessage.textContent = message;
  statusMessage.classList.add("error");
}

function renderCollection(container, records, count, emptyText, titleField, detailField, statusField) {
  container.replaceChildren();
  count.textContent = String(records.length);
  if (!records.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = emptyText;
    container.append(empty);
    return;
  }
  for (const record of records) {
    const card = document.createElement("article");
    card.className = "task";
    const title = document.createElement("h4");
    title.textContent = record[titleField];
    const description = document.createElement("p");
    description.textContent = record[detailField] || "No details recorded";
    const meta = document.createElement("div");
    meta.className = "task-meta";
    meta.textContent = record[statusField];
    card.append(title, description, meta);
    container.append(card);
  }
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    credentials: "same-origin",
    headers: { ...(options.headers || {}), ...(options.body ? { "Content-Type": "application/json" } : {}) },
  });
  if (!response.ok) throw new Error(response.status === 401 ? "Your secure session is missing or expired. Sign in through the protected AEGIS address." : `Request failed (${response.status}).`);
  return response.json();
}

async function loadBriefing() {
  const data = await api("/api/v1/briefing");
  const summary = document.querySelector("#briefing-summary");
  summary.replaceChildren();
  const labels = [
    ["Open tasks", data.summary.open_tasks],
    ["New business records", data.summary.new_business_records],
    ["Pending approvals", data.summary.pending_approvals],
    ["Knowledge notes", data.summary.knowledge_notes],
  ];
  for (const [label, value] of labels) {
    const item = document.createElement("div");
    item.className = "briefing-metric";
    const number = document.createElement("strong");
    number.textContent = String(value);
    const caption = document.createElement("span");
    caption.textContent = label;
    item.append(number, caption);
    summary.append(item);
  }
  document.querySelector("#briefing-generated").textContent = "Generated " + new Date(data.generated_at).toLocaleString();
  const guidance = document.querySelector("#briefing-guidance");
  guidance.replaceChildren();
  for (const message of data.guidance || []) {
    const item = document.createElement("li");
    item.textContent = message;
    guidance.append(item);
  }
}

document.querySelector("#briefing-refresh").addEventListener("click", async () => {
  const button = document.querySelector("#briefing-refresh");
  button.disabled = true;
  try {
    await loadBriefing();
  } catch (error) {
    document.querySelector("#briefing-generated").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

async function loadTasks() {
  const data = await api("/api/v1/tasks");
  renderCollection(taskList, Array.isArray(data.tasks) ? data.tasks : [], taskCount, "No tasks yet. Add the first internal task above.", "title", "description", "status");
}

async function loadLeads() {
  const data = await api("/api/v1/leads");
  renderCollection(leadList, Array.isArray(data.leads) ? data.leads : [], leadCount, "No business records yet.", "organization", "service_interest", "stage");
}
async function loadAudit() {
  const data = await api("/api/v1/audit");
  const events = Array.isArray(data.events) ? data.events : [];
  const list = document.querySelector("#audit-list");
  list.replaceChildren();
  if (!events.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No audit events recorded yet.";
    list.append(empty);
    return;
  }
  for (const event of events) {
    const item = document.createElement("article");
    item.className = "task";
    const action = document.createElement("h4");
    action.textContent = event.action.replaceAll(".", " ");
    const meta = document.createElement("p");
    meta.textContent = event.object_type + " · " + event.object_id + " · " + new Date(event.occurred_at).toLocaleString();
    item.append(action, meta);
    list.append(item);
  }
}

document.querySelector("#audit-refresh").addEventListener("click", async () => {
  const button = document.querySelector("#audit-refresh");
  button.disabled = true;
  try {
    await loadAudit();
  } catch (error) {
    const list = document.querySelector("#audit-list");
    list.replaceChildren();
    const message = document.createElement("p");
    message.className = "error";
    message.textContent = error.message;
    list.append(message);
  } finally {
    button.disabled = false;
  }
});

async function loadApprovals() {
  const data = await api("/api/v1/approvals");
  const records = Array.isArray(data.approvals) ? data.approvals : [];
  approvalCount.textContent = String(records.length);
  approvalList.replaceChildren();
  if (!records.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No approval requests yet.";
    approvalList.append(empty);
    return;
  }
  for (const record of records) {
    const card = document.createElement("article");
    card.className = "task";
    const title = document.createElement("h4");
    title.textContent = record.title;
    const summary = document.createElement("p");
    summary.textContent = record.action_summary;
    const risk = document.createElement("p");
    risk.className = "approval-risk";
    risk.textContent = record.risk_note ? "Risk note: " + record.risk_note : "No risk note supplied.";
    const meta = document.createElement("div");
    meta.className = "task-meta";
    meta.textContent = record.status + " · " + new Date(record.requested_at).toLocaleString();
    card.append(title, summary, risk, meta);
    if (record.status === "pending") {
      const actions = document.createElement("div");
      actions.className = "approval-actions";
      for (const decision of ["approved", "rejected"]) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = decision === "rejected" ? "secondary-button" : "";
        button.textContent = decision === "approved" ? "Approve record" : "Reject record";
        button.addEventListener("click", async () => {
          button.disabled = true;
          try {
            await api("/api/v1/approvals/" + encodeURIComponent(record.id) + "/decision", {
              method: "POST",
              body: JSON.stringify({ decision }),
            });
            approvalMessage.textContent = "Request " + decision + ".";
            await loadApprovals();
          } catch (error) {
            approvalMessage.textContent = error.message;
            approvalMessage.classList.add("error");
            button.disabled = false;
          }
        });
        actions.append(button);
      }
      card.append(actions);
    } else if (record.decided_at) {
      const decided = document.createElement("p");
      decided.className = "muted";
      decided.textContent = "Decision recorded " + new Date(record.decided_at).toLocaleString() + ".";
      card.append(decided);
    }
    approvalList.append(card);
  }
}

const knowledgeForm = document.querySelector("#knowledge-form");
const knowledgeSearchForm = document.querySelector("#knowledge-search-form");
const knowledgeMessage = document.querySelector("#knowledge-message");
const knowledgeList = document.querySelector("#knowledge-list");
const knowledgeCount = document.querySelector("#knowledge-count");

async function loadKnowledge(query = "") {
  const suffix = query ? "?q=" + encodeURIComponent(query) : "";
  const data = await api("/api/v1/knowledge" + suffix);
  const records = Array.isArray(data.items) ? data.items : [];
  knowledgeCount.textContent = String(records.length);
  knowledgeList.replaceChildren();
  if (!records.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = query ? "No matching knowledge notes." : "No knowledge notes yet.";
    knowledgeList.append(empty);
    return;
  }
  for (const record of records) {
    const card = document.createElement("article");
    card.className = "task";
    const title = document.createElement("h4");
    title.textContent = record.title;
    const category = document.createElement("div");
    category.className = "task-meta";
    category.textContent = record.category || "general";
    const preview = document.createElement("p");
    preview.textContent = record.preview || "No preview available.";
    const view = document.createElement("button");
    view.type = "button";
    view.className = "secondary-button";
    view.textContent = "Read full note";
    view.addEventListener("click", async () => {
      view.disabled = true;
      try {
        const detail = await api("/api/v1/knowledge/" + encodeURIComponent(record.id));
        const content = document.createElement("p");
        content.className = "knowledge-full";
        content.textContent = detail.item.body;
        view.replaceWith(content);
      } catch (error) {
        knowledgeMessage.textContent = error.message;
        knowledgeMessage.classList.add("error");
        view.disabled = false;
      }
    });
    const edit = document.createElement("button");
    edit.type = "button";
    edit.className = "secondary-button";
    edit.textContent = "Edit note";
    edit.addEventListener("click", async () => {
      edit.disabled = true;
      try {
        const detail = await api("/api/v1/knowledge/" + encodeURIComponent(record.id));
        document.querySelector("#knowledge-edit-id").value = record.id;
        document.querySelector("#knowledge-title").value = detail.item.title;
        document.querySelector("#knowledge-category").value = detail.item.category || "general";
        document.querySelector("#knowledge-body").value = detail.item.body;
        document.querySelector("#knowledge-save").textContent = "Update knowledge note";
        document.querySelector("#knowledge-cancel").hidden = false;
        document.querySelector("#knowledge-title").focus();
        knowledgeMessage.textContent = "Editing selected note.";
      } catch (error) {
        knowledgeMessage.textContent = error.message;
        knowledgeMessage.classList.add("error");
      } finally {
        edit.disabled = false;
      }
    });
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "secondary-button";
    remove.textContent = "Delete note";
    remove.addEventListener("click", async () => {
      if (!window.confirm("Delete this knowledge note? This cannot be undone.")) return;
      remove.disabled = true;
      try {
        await api("/api/v1/knowledge/" + encodeURIComponent(record.id), { method: "DELETE" });
        knowledgeMessage.textContent = "Knowledge note deleted and audit-recorded.";
        await loadKnowledge(document.querySelector("#knowledge-search").value.trim());
      } catch (error) {
        knowledgeMessage.textContent = error.message;
        knowledgeMessage.classList.add("error");
        remove.disabled = false;
      }
    });
    card.append(title, category, preview, view, edit, remove);
    knowledgeList.append(card);
  }
}

document.querySelector("#knowledge-cancel").addEventListener("click", () => {
  knowledgeForm.reset();
  document.querySelector("#knowledge-edit-id").value = "";
  document.querySelector("#knowledge-save").textContent = "Save knowledge note";
  document.querySelector("#knowledge-cancel").hidden = true;
  knowledgeMessage.textContent = "Edit cancelled.";
});

knowledgeSearchForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const query = document.querySelector("#knowledge-search").value.trim();
  try {
    await loadKnowledge(query);
    knowledgeMessage.textContent = query ? "Search complete." : "Showing all notes.";
    knowledgeMessage.classList.remove("error");
  } catch (error) {
    knowledgeMessage.textContent = error.message;
    knowledgeMessage.classList.add("error");
  }
});

knowledgeForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = knowledgeForm.querySelector("button[type=submit]");
  const title = document.querySelector("#knowledge-title").value.trim();
  const category = document.querySelector("#knowledge-category").value.trim() || "general";
  const body = document.querySelector("#knowledge-body").value.trim();
  const editId = document.querySelector("#knowledge-edit-id").value;
  if (!title || !body) return;
  submit.disabled = true;
  knowledgeMessage.textContent = "Saving knowledge note…";
  knowledgeMessage.classList.remove("error");
  try {
    await api(editId ? "/api/v1/knowledge/" + encodeURIComponent(editId) : "/api/v1/knowledge", {
      method: editId ? "PATCH" : "POST",
      body: JSON.stringify({ title, category, body }),
    });
    knowledgeForm.reset();
    document.querySelector("#knowledge-edit-id").value = "";
    document.querySelector("#knowledge-save").textContent = "Save knowledge note";
    document.querySelector("#knowledge-cancel").hidden = true;
    knowledgeMessage.textContent = editId ? "Knowledge note updated and audit-recorded." : "Knowledge note saved and audit-recorded.";
    await loadKnowledge(document.querySelector("#knowledge-search").value.trim());
  } catch (error) {
    knowledgeMessage.textContent = error.message;
    knowledgeMessage.classList.add("error");
  } finally {
    submit.disabled = false;
  }
});

async function start() {
  try {
    const operator = await api("/api/v1/me");
    statusTitle.textContent = "Secure operator session verified";
    statusMessage.textContent = "AEGIS access is restricted to the configured TrinTech operator identity.";
    statusPanel.hidden = false;
    document.querySelector("#operator-email").textContent = operator.email;
    workspace.hidden = false;
    await Promise.all([loadTasks(), loadLeads(), loadApprovals(), loadKnowledge(), loadBriefing(), loadAudit()]);
  } catch (error) {
    showAccessError("Access not available", error.message);
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = form.querySelector("button[type=submit]");
  const title = document.querySelector("#task-title").value.trim();
  const description = document.querySelector("#task-description").value.trim();
  if (!title) return;
  submit.disabled = true;
  formMessage.textContent = "Saving task…";
  formMessage.classList.remove("error");
  try {
    await api("/api/v1/tasks", { method: "POST", body: JSON.stringify({ title, description }) });
    form.reset();
    formMessage.textContent = "Task created and recorded.";
    await loadTasks();
  } catch (error) {
    formMessage.textContent = error.message;
    formMessage.classList.add("error");
  } finally {
    submit.disabled = false;
  }
});

leadForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = leadForm.querySelector("button[type=submit]");
  const organization = document.querySelector("#lead-organization").value.trim();
  const serviceInterest = document.querySelector("#lead-service").value.trim();
  if (!organization) return;
  submit.disabled = true;
  leadMessage.textContent = "Saving business record…";
  leadMessage.classList.remove("error");
  try {
    await api("/api/v1/leads", { method: "POST", body: JSON.stringify({ organization, service_interest: serviceInterest }) });
    leadForm.reset();
    leadMessage.textContent = "Business record created.";
    await loadLeads();
  } catch (error) {
    leadMessage.textContent = error.message;
    leadMessage.classList.add("error");
  } finally {
    submit.disabled = false;
  }
});

start();

approvalForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submit = approvalForm.querySelector("button[type=submit]");
  const title = document.querySelector("#approval-title").value.trim();
  const action_summary = document.querySelector("#approval-summary").value.trim();
  const risk_note = document.querySelector("#approval-risk").value.trim();
  if (!title || !action_summary) return;
  submit.disabled = true;
  approvalMessage.textContent = "Submitting approval request…";
  approvalMessage.classList.remove("error");
  try {
    await api("/api/v1/approvals", {
      method: "POST",
      body: JSON.stringify({ title, action_summary, risk_note }),
    });
    approvalForm.reset();
    approvalMessage.textContent = "Approval request recorded for human review.";
    await loadApprovals();
  } catch (error) {
    approvalMessage.textContent = error.message;
    approvalMessage.classList.add("error");
  } finally {
    submit.disabled = false;
  }
});
