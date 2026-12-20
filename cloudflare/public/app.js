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

async function loadTasks() {
  const data = await api("/api/v1/tasks");
  renderCollection(taskList, Array.isArray(data.tasks) ? data.tasks : [], taskCount, "No tasks yet. Add the first internal task above.", "title", "description", "status");
}

async function loadLeads() {
  const data = await api("/api/v1/leads");
  renderCollection(leadList, Array.isArray(data.leads) ? data.leads : [], leadCount, "No business records yet.", "organization", "service_interest", "stage");
}

async function start() {
  try {
    const operator = await api("/api/v1/me");
    statusTitle.textContent = "Secure operator session verified";
    statusMessage.textContent = "AEGIS access is restricted to the configured TrinTech operator identity.";
    statusPanel.hidden = false;
    document.querySelector("#operator-email").textContent = operator.email;
    workspace.hidden = false;
    await Promise.all([loadTasks(), loadLeads()]);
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
