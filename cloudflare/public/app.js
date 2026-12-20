const statusTitle = document.querySelector("#status-title");
const statusMessage = document.querySelector("#status-message");
const statusPanel = document.querySelector("#status-panel");
const workspace = document.querySelector("#workspace");
const taskList = document.querySelector("#task-list");
const taskCount = document.querySelector("#task-count");
const form = document.querySelector("#task-form");
const formMessage = document.querySelector("#form-message");

function showAccessError(title, message) {
  statusTitle.textContent = title;
  statusMessage.textContent = message;
  statusMessage.classList.add("error");
}

function renderTasks(tasks) {
  taskList.replaceChildren();
  taskCount.textContent = String(tasks.length);
  if (!tasks.length) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No tasks yet. Add the first internal task above.";
    taskList.append(empty);
    return;
  }
  for (const task of tasks) {
    const card = document.createElement("article");
    card.className = "task";
    const title = document.createElement("h4");
    title.textContent = task.title;
    const description = document.createElement("p");
    description.textContent = task.description || "No description";
    const meta = document.createElement("div");
    meta.className = "task-meta";
    meta.textContent = task.status;
    card.append(title, description, meta);
    taskList.append(card);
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
  renderTasks(Array.isArray(data.tasks) ? data.tasks : []);
}

async function start() {
  try {
    const operator = await api("/api/v1/me");
    statusTitle.textContent = "Secure operator session verified";
    statusMessage.textContent = "AEGIS access is restricted to the configured TrinTech operator identity.";
    statusPanel.hidden = false;
    document.querySelector("#operator-email").textContent = operator.email;
    workspace.hidden = false;
    await loadTasks();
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

start();
