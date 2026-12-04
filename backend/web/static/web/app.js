/* CloudGuard web frontend.
 *
 * Pages load their data from the CloudGuard REST API using the browser's
 * logged-in session, so they follow exactly the same permission rules as the API.
 * All text from the server is escaped before it is shown (protection against XSS).
 */
"use strict";

const CG = (() => {
  const body = document.body;
  const ROLE = body.dataset.role;
  const USER_ID = Number(body.dataset.userId);
  const IS_ADMIN = ROLE === "Admin";

  // ---------- Helpers -------------------------------------------------------

  const $ = (selector) => document.querySelector(selector);

  /** Escape text so it is displayed as text, never run as HTML. */
  function esc(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getCookie(name) {
    const match = document.cookie.match(new RegExp("(^|;\\s*)" + name + "=([^;]*)"));
    return match ? decodeURIComponent(match[2]) : "";
  }

  /** Call the CloudGuard API. Throws an Error with a readable message on failure. */
  async function api(path, { method = "GET", data, params } = {}) {
    const url = new URL("/api/" + path, window.location.origin);
    Object.entries(params || {}).forEach(([key, value]) => {
      if (value !== "" && value !== undefined && value !== null) url.searchParams.set(key, value);
    });
    const options = { method, credentials: "same-origin", headers: { Accept: "application/json" } };
    if (method !== "GET") options.headers["X-CSRFToken"] = getCookie("csrftoken");
    if (data !== undefined) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(data);
    }
    const response = await fetch(url, options);
    if (response.status === 204) return null;
    const result = await response.json().catch(() => ({}));
    // A failed scan is still a valid result to show, so it is returned rather than thrown.
    if (!response.ok && !(result && result.status === "failed")) {
      if (response.status === 401) window.location.href = "/login/?next=" + encodeURIComponent(location.pathname);
      throw new Error(errorText(result) || `Request failed (${response.status}).`);
    }
    return result;
  }

  /** Turn a Django REST Framework error response into one readable message. */
  function errorText(result) {
    if (!result || typeof result !== "object") return "";
    if (typeof result.detail === "string") return result.detail;
    if (typeof result.error === "string") return result.error;
    return Object.entries(result)
      .map(([field, problems]) => {
        const text = Array.isArray(problems) ? problems.join(" ") : typeof problems === "object" ? errorText(problems) : problems;
        return field === "detail" || field === "non_field_errors" ? text : `${field.replace(/_/g, " ")}: ${text}`;
      })
      .join(" ");
  }

  let messageTimer;
  function showMessage(text, kind = "success") {
    const box = $("#message");
    box.textContent = text;
    box.className = "message " + kind;
    box.hidden = false;
    clearTimeout(messageTimer);
    if (kind === "success") messageTimer = setTimeout(() => (box.hidden = true), 4000);
    box.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }
  const showError = (error) => showMessage(error.message || String(error), "error");

  function formData(form) {
    const data = {};
    for (const element of form.elements) {
      if (!element.name) continue;
      if (element.type === "checkbox") data[element.name] = element.checked;
      else if (element.value !== "") data[element.name] = element.value;
    }
    return data;
  }

  function formatDate(value, withTime = true) {
    if (!value) return "–";
    const date = new Date(value.length === 10 ? value + "T00:00:00" : value);
    return withTime
      ? date.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
      : date.toLocaleDateString(undefined, { dateStyle: "medium" });
  }

  const LABELS = {
    open: "Open", investigating: "Investigating", resolved: "Resolved", closed: "Closed",
    todo: "To do", in_progress: "In progress", done: "Done",
    completed: "Completed", failed: "Failed", running: "Running",
    production: "Production", staging: "Staging", development: "Development",
    LAMBDA: "Lambda", OTHER: "Other",
    create: "Create", update: "Update", delete: "Delete", login: "Login", login_failed: "Failed login", logout: "Logout",
    cloudresource: "Resource", incident: "Incident", remediationtask: "Task", user: "User",
  };
  const label = (value) => LABELS[value] || value;
  const badge = (value, kind) => `<span class="badge ${esc(kind || String(value).toLowerCase())}">${esc(label(value))}</span>`;
  const yesNo = (value, risky) => (value === risky ? `<span class="flag bad">${value ? "Yes" : "No"}</span>` : `<span class="flag">${value ? "Yes" : "No"}</span>`);

  function fillTable(tbody, rows, emptyEl) {
    tbody.innerHTML = rows.join("");
    if (emptyEl) emptyEl.hidden = rows.length > 0;
  }

  /** Simple horizontal bar chart: data is {label: count}. */
  function barChart(container, data, colors = {}) {
    const max = Math.max(1, ...Object.values(data));
    container.innerHTML = Object.entries(data)
      .map(([name, count]) => `
        <div class="bar-row">
          <span class="bar-label">${esc(label(name))}</span>
          <span class="bar-track"><span class="bar ${esc(colors[name] || "")}" style="width:${(count / max) * 100}%"></span></span>
          <span class="bar-value">${esc(count)}</span>
        </div>`)
      .join("");
  }

  /** Read filters from the page URL so links like /tasks/?overdue=true work. */
  function initFiltersFromUrl(mapping) {
    const params = new URLSearchParams(location.search);
    Object.entries(mapping).forEach(([param, selector]) => {
      const el = $(selector);
      if (!el || !params.has(param)) return;
      if (el.type === "checkbox") el.checked = params.get(param) === "true";
      else {
        const value = params.get(param);
        if (![...el.options].some((o) => o.value === value)) el.add(new Option(value, value));
        el.value = value;
      }
    });
  }

  // Buttons with data-toggle="form-id" show or hide that form.
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-toggle]");
    if (!button) return;
    const target = document.getElementById(button.dataset.toggle);
    target.hidden = !target.hidden;
    if (!target.hidden) target.querySelector("input, select, textarea")?.focus();
  });

  // ---------- Pages ---------------------------------------------------------

  const RISK_COLORS = { Low: "low", Medium: "medium", High: "high", Critical: "critical" };

  async function dashboard() {
    try {
      const d = await api("dashboard/");
      $("#generated").textContent = "Updated " + formatDate(d.generated_at);
      $("#t-resources").textContent = d.resources.total;
      $("#t-critical").textContent = d.resources.by_risk_level.Critical;
      $("#t-incidents").textContent = d.incidents.active;
      $("#t-overdue").textContent = d.tasks.overdue;
      $("#t-mytasks").textContent = d.tasks.my_open_tasks;

      barChart($("#chart-risk"), d.resources.by_risk_level, RISK_COLORS);
      barChart($("#chart-severity"), d.incidents.active_by_severity, RISK_COLORS);
      const minutes = d.incidents.average_minutes_to_resolve;
      $("#mttr").textContent = minutes === null
        ? "No incidents resolved yet."
        : "Average time to resolve: " + (minutes < 120 ? `${minutes} minute${minutes === 1 ? "" : "s"}` : `${d.incidents.average_hours_to_resolve} hours`);

      fillTable($("#top-riskiest"), d.resources.top_riskiest.map((r) => `
        <tr><td>${esc(r.name)}</td><td>${esc(r.risk_score)}</td><td>${badge(r.risk_level)}</td></tr>`));
      if (!d.resources.top_riskiest.length) $("#top-riskiest").innerHTML = `<tr><td colspan="3" class="muted">No risky resources.</td></tr>`;

      $("#s-public").textContent = d.resources.public;
      $("#s-unencrypted").textContent = d.resources.unencrypted;
      $("#s-production").textContent = d.resources.by_environment.production;
      $("#s-unresolved").textContent = d.incidents.unresolved_critical;

      if (d.security_activity) {
        $("#a-failed").textContent = d.security_activity.failed_logins_last_24h;
        $("#a-changes").textContent = d.security_activity.changes_last_24h;
        const targeted = d.security_activity.most_targeted_usernames;
        fillTable($("#a-targeted"), targeted.map((t) => `<tr><td>${esc(t.username)}</td><td>${esc(t.attempts)}</td></tr>`));
        if (!targeted.length) $("#a-targeted").innerHTML = `<tr><td colspan="2" class="muted">No failed logins.</td></tr>`;
      }
    } catch (error) {
      showError(error);
    }
  }

  async function resources() {
    initFiltersFromUrl({ risk_level: "#filter-risk" });

    async function load() {
      try {
        const rows = await api("resources/", { params: { risk_level: $("#filter-risk").value, ordering: $("#sort").value } });
        fillTable($("#rows"), rows.map((r) => `
          <tr data-id="${esc(r.id)}">
            <td><strong>${esc(r.name)}</strong>${r.cloud_id ? `<div class="muted small">${esc(r.cloud_id)}</div>` : ""}
                ${r.description ? `<div class="muted small">${esc(r.description)}</div>` : ""}</td>
            <td>${esc(label(r.resource_type))}</td>
            <td>${esc(label(r.environment))}</td>
            <td>${IS_ADMIN ? `<input type="checkbox" data-field="is_public" ${r.is_public ? "checked" : ""} aria-label="Public">` : yesNo(r.is_public, true)}</td>
            <td>${IS_ADMIN ? `<input type="checkbox" data-field="is_encrypted" ${r.is_encrypted ? "checked" : ""} aria-label="Encrypted">` : yesNo(r.is_encrypted, false)}</td>
            <td>${IS_ADMIN ? `<input type="checkbox" data-field="has_sensitive_data" ${r.has_sensitive_data ? "checked" : ""} aria-label="Sensitive data">` : yesNo(r.has_sensitive_data, true)}</td>
            <td class="nowrap"><span class="score">${esc(r.risk_score)}</span> ${badge(r.risk_level)}</td>
            ${IS_ADMIN ? `<td><button class="link danger-text" data-delete>Delete</button></td>` : ""}
          </tr>`), $("#empty"));
      } catch (error) {
        showError(error);
      }
    }

    $("#filter-risk").addEventListener("change", load);
    $("#sort").addEventListener("change", load);

    if (IS_ADMIN) {
      $("#add-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
          const created = await api("resources/", { method: "POST", data: formData(event.target) });
          event.target.reset();
          event.target.hidden = true;
          showMessage(`Added "${created.name}" with risk score ${created.risk_score} (${created.risk_level}).`);
          load();
        } catch (error) {
          showError(error);
        }
      });

      $("#rows").addEventListener("change", async (event) => {
        const box = event.target.closest("input[data-field]");
        if (!box) return;
        const id = box.closest("tr").dataset.id;
        try {
          const updated = await api(`resources/${id}/`, { method: "PATCH", data: { [box.dataset.field]: box.checked } });
          showMessage(`"${updated.name}" now scores ${updated.risk_score} (${updated.risk_level}).`);
          load();
        } catch (error) {
          box.checked = !box.checked;
          showError(error);
        }
      });

      $("#rows").addEventListener("click", async (event) => {
        if (!event.target.closest("[data-delete]")) return;
        const row = event.target.closest("tr");
        const name = row.querySelector("strong").textContent;
        if (!confirm(`Delete "${name}"? This cannot be undone.`)) return;
        try {
          await api(`resources/${row.dataset.id}/`, { method: "DELETE" });
          showMessage(`Deleted "${name}".`);
          load();
        } catch (error) {
          showError(error);
        }
      });
    }
    load();
  }

  async function incidents() {
    initFiltersFromUrl({ status: "#filter-status", severity: "#filter-severity" });

    async function load() {
      try {
        const rows = await api("incidents/", { params: { status: $("#filter-status").value, severity: $("#filter-severity").value } });
        fillTable($("#rows"), rows.map((i) => `
          <tr class="clickable" data-href="/incidents/${esc(i.id)}/">
            <td><a href="/incidents/${esc(i.id)}/"><strong>${esc(i.title)}</strong></a></td>
            <td>${esc(i.resource_name)}</td>
            <td>${badge(i.severity)}</td>
            <td>${badge(i.status, "status-" + i.status)}</td>
            <td>${esc(i.tasks_remaining)}</td>
            <td>${esc(formatDate(i.created_at))}<div class="muted small">${esc(i.reported_by || "")}</div></td>
          </tr>`), $("#empty"));
      } catch (error) {
        showError(error);
      }
    }

    $("#rows").addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-href]");
      if (row && !event.target.closest("a")) location.href = row.dataset.href;
    });
    $("#filter-status").addEventListener("change", load);
    $("#filter-severity").addEventListener("change", load);

    try {
      const resourceList = await api("resources/", { params: { ordering: "name" } });
      $("#resource-select").innerHTML = resourceList
        .map((r) => `<option value="${esc(r.id)}">${esc(r.name)} (${esc(r.risk_level)})</option>`)
        .join("");
    } catch (error) {
      showError(error);
    }

    $("#add-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      try {
        const data = formData(event.target);
        data.resource = Number(data.resource);
        const created = await api("incidents/", { method: "POST", data });
        location.href = `/incidents/${created.id}/`;
      } catch (error) {
        showError(error);
      }
    });
    load();
  }

  async function incidentDetail(id) {
    const NEXT = {
      open: [["investigating", "Start investigating"]],
      investigating: [["resolved", "Resolve…"]],
      resolved: [["closed", "Close incident"], ["investigating", "Reopen"]],
      closed: [],
    };
    const ORDER = ["open", "investigating", "resolved", "closed"];

    async function load() {
      try {
        const incident = await api(`incidents/${id}/`);
        document.title = `${incident.title} · CloudGuard`;
        $("#title").textContent = incident.title;
        $("#description").textContent = incident.description;
        $("#resource").textContent = incident.resource_name;
        $("#severity").innerHTML = badge(incident.severity);
        $("#status").innerHTML = badge(incident.status, "status-" + incident.status);
        $("#reported").textContent = `${incident.reported_by || "Unknown"} on ${formatDate(incident.created_at)}`;
        $("#resolved").textContent = formatDate(incident.resolved_at);
        $("#resolution-box").hidden = !incident.resolution_notes;
        $("#resolution").textContent = incident.resolution_notes;

        const current = ORDER.indexOf(incident.status);
        document.querySelectorAll("#workflow li").forEach((li) => {
          const step = ORDER.indexOf(li.dataset.step);
          li.className = step < current ? "done" : step === current ? "current" : "";
        });

        if (incident.status !== "investigating") $("#resolve-form").hidden = true;
        // Closed incidents cannot receive new tasks.
        const addTask = document.querySelector('[data-toggle="task-form"]');
        if (addTask) addTask.hidden = incident.status === "closed";
        if (incident.status === "closed" && $("#task-form")) $("#task-form").hidden = true;
        $("#next-actions").innerHTML = NEXT[incident.status]
          .map(([status, text]) => `<button data-status="${status}" class="${status === "investigating" && incident.status === "resolved" ? "" : "primary"}">${text}</button>`)
          .join("") || `<p class="muted">This incident is closed.</p>`;

        const tasks = await api("tasks/", { params: { incident: id } });
        fillTable($("#tasks"), tasks.map((t) => `
          <tr data-id="${esc(t.id)}">
            <td>${esc(t.title)}</td>
            <td>${esc(t.assigned_to_username)}</td>
            <td class="${t.is_overdue ? "overdue" : ""}">${esc(formatDate(t.due_date, false))}${t.is_overdue ? " (overdue)" : ""}</td>
            <td>${taskStatusControl(t)}</td>
          </tr>`), $("#no-tasks"));
      } catch (error) {
        showError(error);
      }
    }

    $("#next-actions").addEventListener("click", async (event) => {
      const button = event.target.closest("button[data-status]");
      if (!button) return;
      if (button.dataset.status === "resolved") {
        $("#resolve-form").hidden = false;
        $("#resolve-form textarea").focus();
        return;
      }
      await changeStatus({ status: button.dataset.status });
    });

    $("#resolve-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      await changeStatus({ status: "resolved", resolution_notes: event.target.resolution_notes.value });
    });

    async function changeStatus(data) {
      try {
        const updated = await api(`incidents/${id}/`, { method: "PATCH", data });
        $("#resolve-form").hidden = true;
        $("#resolve-form").reset();
        showMessage(`Incident is now ${label(updated.status).toLowerCase()}.`);
        load();
      } catch (error) {
        showError(error);
      }
    }

    $("#tasks").addEventListener("change", (event) => updateTaskStatus(event, load));

    if (IS_ADMIN) {
      $("#delete").addEventListener("click", async () => {
        if (!confirm("Delete this incident and its tasks? This cannot be undone.")) return;
        try {
          await api(`incidents/${id}/`, { method: "DELETE" });
          location.href = "/incidents/";
        } catch (error) {
          showError(error);
        }
      });

      try {
        const users = await api("auth/users/");
        $("#assignee-select").innerHTML = users
          .map((u) => `<option value="${esc(u.id)}" ${u.id === USER_ID ? "selected" : ""}>${esc(u.username)} (${esc(u.role)})</option>`)
          .join("");
      } catch (error) {
        showError(error);
      }

      $("#task-form").addEventListener("submit", async (event) => {
        event.preventDefault();
        try {
          const data = formData(event.target);
          data.incident = id;
          data.assigned_to = Number(data.assigned_to);
          await api("tasks/", { method: "POST", data });
          event.target.reset();
          event.target.hidden = true;
          showMessage("Task assigned.");
          load();
        } catch (error) {
          showError(error);
        }
      });
    }
    load();
  }

  /** Admins and the assignee get a status dropdown; everyone else sees a badge. */
  function taskStatusControl(task) {
    if (!IS_ADMIN && task.assigned_to !== USER_ID) return badge(task.status, "status-" + task.status);
    const options = [["todo", "To do"], ["in_progress", "In progress"], ["done", "Done"]]
      .map(([value, text]) => `<option value="${value}" ${task.status === value ? "selected" : ""}>${text}</option>`)
      .join("");
    return `<select data-task-status aria-label="Task status">${options}</select>`;
  }

  async function updateTaskStatus(event, reload) {
    const select = event.target.closest("select[data-task-status]");
    if (!select) return;
    const id = select.closest("tr").dataset.id;
    try {
      await api(`tasks/${id}/`, { method: "PATCH", data: { status: select.value } });
      showMessage(`Task marked "${label(select.value).toLowerCase()}".`);
      reload();
    } catch (error) {
      showError(error);
      reload();
    }
  }

  async function tasks() {
    initFiltersFromUrl({ assigned_to: "#filter-assigned", status: "#filter-status", overdue: "#filter-overdue" });

    async function load() {
      try {
        const rows = await api("tasks/", {
          params: {
            assigned_to: $("#filter-assigned").value,
            status: $("#filter-status").value,
            overdue: $("#filter-overdue").checked ? "true" : "",
          },
        });
        fillTable($("#rows"), rows.map((t) => `
          <tr data-id="${esc(t.id)}">
            <td>${esc(t.title)}</td>
            <td><a href="/incidents/${esc(t.incident)}/">${esc(t.incident_title)}</a></td>
            <td>${esc(t.assigned_to_username)}</td>
            <td class="${t.is_overdue ? "overdue" : ""}">${esc(formatDate(t.due_date, false))}${t.is_overdue ? " (overdue)" : ""}</td>
            <td>${taskStatusControl(t)}</td>
          </tr>`), $("#empty"));
      } catch (error) {
        showError(error);
      }
    }

    ["#filter-assigned", "#filter-status", "#filter-overdue"].forEach((s) => $(s).addEventListener("change", load));
    $("#rows").addEventListener("change", (event) => updateTaskStatus(event, load));
    load();
  }

  async function scans() {
    async function load() {
      try {
        const rows = await api("scans/");
        fillTable($("#rows"), rows.map((s) => `
          <tr>
            <td>${esc(formatDate(s.started_at))}</td>
            <td>${esc(s.mode === "aws" ? `AWS (${s.region})` : "Demo")}</td>
            <td>${esc(s.started_by || "–")}</td>
            <td>${badge(s.status, "status-" + s.status)}${s.error_message ? `<div class="muted small">${esc(s.error_message)}</div>` : ""}</td>
            <td>${esc(s.resources_found)}</td>
            <td>${esc(s.resources_created)}</td>
            <td>${esc(s.resources_updated)}</td>
            <td>${s.critical_found ? `<strong class="danger-text">${esc(s.critical_found)}</strong>` : "0"}</td>
          </tr>`), $("#empty"));
      } catch (error) {
        showError(error);
      }
    }

    if (IS_ADMIN) {
      $("#run-scan").addEventListener("click", async (event) => {
        const button = event.target;
        button.disabled = true;
        button.textContent = "Scanning…";
        try {
          const result = await api("scans/", { method: "POST", data: { mode: $("#scan-mode").value } });
          if (result.status === "failed") showMessage("Scan failed: " + result.error_message, "error");
          else showMessage(`Scan complete: ${result.resources_found} resources found, ${result.critical_found} Critical.`);
          load();
        } catch (error) {
          showError(error);
        } finally {
          button.disabled = false;
          button.textContent = "Run scan";
        }
      });
    }
    load();
  }

  async function audit() {
    function describeChanges(entry) {
      const changes = Object.entries(entry.changes || {});
      if (!changes.length) return "";
      if (entry.action === "login_failed") return `Tried username: ${esc(entry.changes.username)}`;
      if (entry.action === "create" || entry.action === "delete") return `<span class="muted">${changes.length} fields</span>`;
      return changes
        .map(([field, [before, after]]) => `<div><code>${esc(field)}</code>: ${showValue(before)} → <strong>${showValue(after)}</strong></div>`)
        .join("");
    }

    function showValue(value) {
      if (value === null || value === "") return '<span class="muted">empty</span>';
      if (typeof value === "boolean") return value ? "Yes" : "No";
      if (typeof value === "string" && /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(value)) return esc(formatDate(value.replace(" ", "T")));
      return esc(value);
    }

    async function load() {
      try {
        const rows = await api("audit-logs/", { params: { action: $("#filter-action").value, object_type: $("#filter-type").value } });
        fillTable($("#rows"), rows.map((e) => `
          <tr>
            <td>${esc(formatDate(e.timestamp))}</td>
            <td>${esc(e.actor_username || "anonymous")}</td>
            <td>${badge(e.action, "action-" + e.action)}</td>
            <td>${esc(label(e.object_type))}${e.object_repr ? `<div class="muted small">${esc(e.object_repr)}</div>` : ""}</td>
            <td class="changes">${describeChanges(e)}</td>
            <td>${esc(e.ip_address || "–")}</td>
          </tr>`), $("#empty"));
      } catch (error) {
        showError(error);
      }
    }
    $("#filter-action").addEventListener("change", load);
    $("#filter-type").addEventListener("change", load);
    load();
  }

  return { pages: { dashboard, resources, incidents, incidentDetail, tasks, scans, audit }, esc, errorText };
})();
