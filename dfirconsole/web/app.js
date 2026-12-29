/* Kage DFIR Toolkit — front-end controller.
   A single WebSocket feeds the console, the step states and the results; REST
   calls are only used for actions (run, stop, configure). */

const $ = (sel) => document.querySelector(sel);
const LEVELS = ["critical", "high", "medium", "low", "informational"];
const CAT_LABEL = {
  auth: "Authentication", infection: "Infection", execution: "Execution",
  network: "Network", evasion: "Evasion", other: "Other",
};

// The table column is narrow and the colour already carries the identity, so
// the badge uses a short form there. Filter chips keep the full name.
const CAT_SHORT = {
  auth: "Auth", infection: "Infection", execution: "Execution",
  network: "Network", evasion: "Evasion", other: "Other",
};
const CAT_ORDER = ["auth", "infection", "execution", "network", "evasion", "other"];

const LEVEL_LABEL = {
  critical: "critical", high: "high", medium: "medium",
  low: "low", informational: "info",
};
const STATUS_LABEL = {
  pending: "pending", running: "running", done: "sealed",
  failed: "failed", skipped: "skipped",
};

const SECRETS = { virustotal_key: "#setVT", abuseipdb_key: "#setAbuse", anthropic_key: "#setAI",
                  remote_password: "#setRemotePassword" };

const state = {
  steps: [],
  report: null,
  ai: null,
  selected: new Set(),
  filters: new Set(["critical", "high", "medium"]),
  search: "",
  running: false,
  startedAt: null,
  finishedAt: null,
  selectionReady: false,
  yara: [],
  system: null,
  cats: new Set(CAT_ORDER),
  yaraLevels: new Set(LEVELS),
  yaraSearch: "",
  route: "/",
  pendingProvider: "anthropic",
  reader: { list: [], index: 0, kind: "alert" },
  mft: null,
  imported: null,
  settings: null,
  risks: new Set(["high", "medium", "low"]),
  fileSearch: "",
  artefact: "",
};

/* ---------------- talking to the server ----------------
   A closed server made every button do nothing at all: each call now ends
   with an answer the analyst can read. */
async function api(url, options) {
  let response;
  try {
    response = await fetch(url, options);
  } catch (_) {
    return { ok: false, detail: "Kage does not answer. Is its window still open?" };
  }
  const data = await response.json().catch(() => ({}));
  if (response.ok) return { ok: true, data };
  const detail = Array.isArray(data.detail)
    ? data.detail.map((d) => `${(d.loc || []).slice(-1)[0]}: ${d.msg}`).join(" · ")
    : data.detail || `HTTP ${response.status}`;
  return { ok: false, detail };
}

const post = (url, body) => api(url, {
  method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}),
});

function toast(message, bad = false) {
  const note = document.createElement("div");
  note.className = "toast" + (bad ? " toast--bad" : "");
  note.textContent = message;
  $("#toasts").append(note);
  setTimeout(() => note.remove(), bad ? 9000 : 4500);
}

/* A question with named answers. Resolves to the chosen value, or null when
   closed with Esc. */
function ask(title, message, answers) {
  const box = $("#ask");
  $("#askTitle").textContent = title;
  $("#askText").textContent = message;
  $("#askButtons").innerHTML = "";
  return new Promise((resolve) => {
    const done = (value) => { box.onclose = null; box.close(); resolve(value); };
    answers.forEach(({ label, value, main }) => {
      const button = document.createElement("button");
      button.className = "btn" + (main ? " btn--primary" : "");
      button.dataset.answer = String(value);
      button.textContent = label;
      button.addEventListener("click", () => done(value));
      $("#askButtons").append(button);
    });
    box.onclose = () => { box.onclose = null; resolve(null); };
    box.showModal();
  });
}

/* ---------------- view navigation ----------------
   The analysis lives on the server, so switching views triggers no reload and
   cannot lose anything. We simply reveal one section.                        */
const ROUTES = ["/", "/alerts", "/indicators", "/system", "/files", "/yara", "/attack",
                "/summary", "/log"];
const PAGE_NAMES = {
  "/": "Overview", "/alerts": "Alerts", "/indicators": "Indicators", "/system": "System",
  "/files": "Files", "/yara": "YARA", "/attack": "ATT&CK", "/summary": "Summary", "/log": "Log",
};

function navigate(route, push = true) {
  if (route === "/settings") {          // an address of its own, over the overview
    history.replaceState({ route: "/" }, "", "/");
    openDrawer();
    route = "/";
  }
  if (!ROUTES.includes(route)) route = "/";
  state.route = route;
  if (push && location.pathname !== route) history.pushState({ route }, "", route);

  document.querySelectorAll(".view").forEach((view) => {
    view.hidden = view.dataset.view !== route;
  });
  document.querySelectorAll(".nav__item").forEach((item) => {
    const here = item.dataset.route === route;
    item.classList.toggle("is-active", here);
    if (here) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
  });
  updateTitle();

  // Some views redraw on display: their tables may have been filled while
  // they were hidden.
  if (route === "/alerts") renderAlerts();
  if (route === "/indicators") renderIocs();
  if (route === "/system") renderSystem();
  if (route === "/yara") renderYara();
  if (route === "/files") renderFiles();
  // The histogram follows the alert filters on the Alerts page only.
  if (route !== "/alerts") drawSpark((state.report && state.report.activity) || []);
  if (route === "/attack") renderAttack();
  if (route === "/summary") renderAi();
  if (route === "/") renderOverview();
  if (route === "/log") syncSecondConsole();
}

function updateTitle() {
  const name = (state.settings && state.settings.case_name) || "Kage";
  document.title = `${PAGE_NAMES[state.route]} · ${name} — Kage`;
}

document.getElementById("nav").addEventListener("click", (event) => {
  const link = event.target.closest(".nav__item");
  if (!link) return;
  event.preventDefault();
  navigate(link.dataset.route);
});

window.addEventListener("popstate", () => navigate(location.pathname, false));

/* ---------------- AI provider catalogue ---------------- */
let providers = [];

async function loadProviders() {
  try {
    const response = await fetch("/api/providers");
    providers = (await response.json()).providers || [];
  } catch (_) {
    providers = [];
  }
  const select = $("#setProvider");
  select.innerHTML = "";
  providers.forEach((p) => {
    const option = document.createElement("option");
    option.value = p.id;
    option.textContent = p.label;
    select.append(option);
  });
  if (state.pendingProvider) {
    select.value = state.pendingProvider;
    describeProvider();
  }
}

function describeProvider() {
  const spec = providers.find((p) => p.id === $("#setProvider").value);
  const hint = $("#baseUrlHint");
  const input = $("#setBaseUrl");
  if (!spec) return;
  // The local summary needs no key, URL or model: showing those fields only
  // made people think something was missing.
  document.querySelectorAll("#drawer [data-ai]").forEach((field) => {
    field.hidden = spec.id === "none";
  });
  input.placeholder = spec.base_url || "https://…";
  $("#setModel").placeholder = spec.default_model || "model name";
  hint.textContent = spec.base_url
    ? `defaults to ${spec.base_url}`
    : spec.id === "custom" ? "required for this choice" : "not applicable";
}

$("#setProvider").addEventListener("change", describeProvider);

/* ---------------- connection ---------------- */
let socket = null;
let retry = 0;

function connect() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  socket = new WebSocket(`${proto}://${location.host}/ws`);

  socket.onopen = () => {
    retry = 0;
    setLink("is-live", "stream open");
  };
  socket.onclose = () => {
    setLink("is-down", "stream lost — reconnecting…");
    retry = Math.min(retry + 1, 6);
    setTimeout(connect, 500 * retry);
  };
  socket.onmessage = (event) => handle(JSON.parse(event.data));
}

function setLink(cls, label) {
  const dot = $("#linkDot");
  dot.className = "dot " + cls;
  $("#linkLabel").textContent = label;
}

// Sequence number of the last server event applied. A "hello" (first
// connection, reconnection, or resync after falling behind) replaces the
// console with the backlog, so events it already covers are skipped rather
// than shown twice.
let lastSeq = 0;

// A scan sends thousands of verdicts: redraw the table once per frame, not
// once per verdict (1,500 of them used to block the page for seconds).
const queued = new Set();
function soon(render) {
  if (queued.has(render)) return;
  queued.add(render);
  requestAnimationFrame(() => { queued.delete(render); render(); });
}

function handle(event) {
  if (event.kind !== "hello" && event.seq != null) {
    if (event.seq <= lastSeq) return;
    lastSeq = event.seq;
  }
  switch (event.kind) {
    case "hello":
      $("#console").innerHTML = "";
      pending = [];
      lastSeq = 0;
      // The backlog can hold thousands of entries: keep only the tail, the log
      // file remains the complete source.
      (event.backlog || []).slice(-MAX_LINES).forEach(handle);
      lastSeq = Math.max(lastSeq, event.seq || 0);
      applySnapshot(event.snapshot);
      break;
    case "log":
      appendLog(event);
      break;
    case "step":
      mergeStep(event.step);
      break;
    case "ioc":
      patchIoc(event.ioc);
      break;
    case "score":
      if (state.report) {
        state.report.risk_score = event.risk_score;
        state.report.score_breakdown = event.score_breakdown;
        state.report.verdict = event.verdict;
        soon(renderVerdict);
      }
      break;
    case "system":
      state.system = event.system;
      renderSystem();
      renderOverview();
      break;
    case "yara":
      state.yara.push(event.alert);
      soon(renderYara);
      break;
    case "ai":
      state.ai = event.ai;
      renderAi();
      break;
    case "settings":
      applySettings(event.settings);
      break;
    case "run":
      if (event.state === "started") {
        state.running = true;
        state.startedAt = Date.now();
        state.finishedAt = null;
      } else {
        state.running = false;
        // Freeze the clock: a timer still counting after the chain ended
        // suggests something is still working when nothing is.
        state.finishedAt = Date.now();
      }
      if (event.snapshot) applySnapshot(event.snapshot);
      renderControls();
      break;
  }
}

/* ---------------- state ---------------- */
function applySnapshot(snap) {
  if (!snap) return;
  state.steps = snap.steps || [];
  state.report = snap.report;
  // The server is the only source of truth: keeping the old value when it has
  // none left the previous case's system and YARA pages in a second tab.
  state.yara = !snap.thor ? []
    : Array.isArray(snap.thor.entries) && snap.thor.entries.length
      ? snap.thor.entries : (snap.thor.alerts || []);
  state.system = snap.system || null;
  state.mft = snap.mft || null;
  state.ai = snap.ai;
  applyImported(snap.imported || null);
  state.running = !!snap.running;
  state.startedAt = snap.started_at ? snap.started_at * 1000 : null;
  state.finishedAt = snap.finished_at && !snap.running ? snap.finished_at * 1000 : null;
  if (!state.selectionReady && state.steps.length) {
    state.selectionReady = true;
    // Each step carries its own default: the YARA scan stays unticked.
    state.steps.forEach((s) => { if (s.default_on !== false) state.selected.add(s.id); });
  }
  applySettings(snap.settings);
  renderChain();
  renderControls();
  renderReport();
  renderAi();
  renderYara();
  renderFiles();
  renderSystem();
  renderOverview();
  updateCounters();
}

/* A case opened from a file: say so, and only leave ticked what makes sense
   far from the machine. */
function applyImported(imported) {
  const before = state.imported;
  state.imported = imported;
  const banner = $("#importedBanner");
  banner.hidden = !imported;
  if (imported) {
    banner.textContent = `Case opened from a file`
      + (imported.host ? `, collected on ${imported.host}` : "")
      + (imported.saved ? `, saved ${fmt(imported.saved)} UTC` : "")
      + ". The evidence itself is not on this computer: only the enrichment and the summary can run again.";
    if (!before) state.selected = new Set(["enrich", "ai"]);
  } else if (before) {
    state.selected = new Set(state.steps.filter((x) => x.default_on !== false).map((x) => x.id));
  }
}

function updateCounters() {
  $("#nFiles").textContent = state.mft ? state.mft.total_findings : 0;
  const system = state.system || {};
  const alerts = (system.findings || []).length;
  $("#nSystem").textContent = alerts;
  $("#nYara").textContent = (state.yara || []).length;
  $("#nIocs").textContent = ((state.report && state.report.iocs) || []).length;
  $("#nAlerts").textContent = ((state.report && state.report.findings) || []).length;
}

/* Only the fields that matter for the chosen evidence source are shown: a
   CyLR argument field next to a disk image path invites the wrong edit. */
// The YARA scope is a path on whichever machine THOR runs on.
function describeYaraScope(source) {
  const input = $("#setYaraPath");
  input.placeholder = source === "remote"
    ? "on the remote host — empty: C:\\Users; C:\\ProgramData; C:\\Windows\\Temp; C:\\PerfLogs"
    : "C:\\ or C:\\Users\\target";
}

function showSourceFields() {
  describeYaraScope($("#setLogsSource").value);
  const source = $("#setLogsSource").value;
  document.querySelectorAll("#drawer [data-source]").forEach((field) => {
    field.hidden = !field.dataset.source.split(" ").includes(source);
  });
}

function applySettings(settings, force = false) {
  if (!settings) return;
  state.settings = settings;
  updateTitle();
  $("#caseName").textContent = settings.case_name || "NO REFERENCE";
  $("#wsLabel").textContent = settings.workspace || "—";
  $(".bar__sub").title = settings.workspace || "";
  const imageName = (settings.image_path || "").split(/[\\/]/).pop();
  $("#modeLabel").textContent = state.imported ? "opened from a file"
    : settings.demo_mode ? "demonstration mode"
    : settings.logs_source === "image"
      ? `disk image · ${imageName || "none selected"}`
      : settings.logs_source === "remote"
        ? `remote · ${settings.remote_host || "no host set"}`
        : `live run · ${settings.platform}`;

  // Every end of a run sends the settings again. With the drawer open, that
  // erased what was being typed.
  if (!$("#drawer").hidden && !force) return;

  $("#setWorkspace").value = settings.workspace || "";
  $("#setCase").value = settings.case_name || "";
  $("#setAnalyst").value = settings.analyst || "";
  $("#setModel").value = settings.ai_model || "";
  state.pendingProvider = settings.ai_provider || "none";
  if (providers.length) {
    $("#setProvider").value = state.pendingProvider;
    describeProvider();
  }
  $("#setBaseUrl").value = settings.ai_base_url || "";
  $("#setLimit").value = settings.enrich_limit ?? 0;
  $("#setLogsSource").value = settings.logs_source || "collector";
  $("#setImagePath").value = settings.image_path || "";
  $("#setImageBudget").value = settings.image_files_mb ?? 1024;
  $("#setRemoteHost").value = settings.remote_host || "";
  $("#setRemoteUser").value = settings.remote_user || "";
  $("#setRemoteSsl").checked = !!settings.remote_ssl;
  $("#setRemotePassword").value = "";
  $("#setRemotePassword").placeholder = settings.remote_password_set
    ? "set for this session" : "not set";
  const remoteOption = $('#setLogsSource option[value="remote"]');
  remoteOption.disabled = settings.remote_support === false;
  remoteOption.textContent = settings.remote_support === false
    ? "Remote host (needs pypsrp)"
    : "Remote host (WinRM)";
  const imageOption = $('#setLogsSource option[value="image"]');
  imageOption.disabled = settings.image_support === false;
  imageOption.textContent = settings.image_support === false
    ? "Disk image (needs dissect.target)"
    : "Disk image";
  showSourceFields();
  $("#setCylrArgs").value = settings.cylr_args || "";
  $("#setThorArgs").value = settings.thor_args || "";
  $("#setThorArgs").placeholder = settings.thor_default || "";
  $("#setYaraPath").value = settings.yara_path || "";
  $("#setMftPath").value = settings.mft_path || "";
  $("#setThorTimeout").value = settings.thor_timeout_min ?? 0;
  $("#setLogsPath").value = settings.logs_path || "";
  $("#setDemo").checked = !!settings.demo_mode;

  if (settings.keyfile) {
    $("#keyfilePath").textContent = settings.keyfile;
    $("#keyfileState").textContent = settings.keyfile_present
      ? "(file detected)" : "(file missing — see apikeys.env.example)";
  }

  const keys = settings.keys || {};
  const previews = settings.key_previews || {};
  const origins = settings.key_origins || {};

  [["#setVT", "#hintVT", "virustotal", "virustotal_key"],
   ["#setAbuse", "#hintAbuse", "abuseipdb", "abuseipdb_key"],
   ["#setAI", "#hintAI", "anthropic", "anthropic_key"]].forEach(
    ([input, hint, key, field]) => {
      const present = keys[key];
      $(input).placeholder = present
        ? "loaded — leave empty to keep it"
        : "not configured";
      // Truncated preview: enough to recognise the key, never enough to use
      // it. Together with its origin, that answers the first question asked
      // when a key does not work.
      $(hint).textContent = present
        ? `${previews[key] || ""} · ${origins[field] || "config.json"}`
        : "";
      // Emptying the field means "keep it", so removing needs its own button.
      // A key from apikeys.env or the environment is removed there.
      if (present && (origins[field] || "config.json") === "config.json") {
        const drop = document.createElement("button");
        drop.type = "button";
        drop.className = "keyhint__drop";
        drop.textContent = "remove";
        drop.addEventListener("click", async (e) => {
          e.preventDefault();
          const result = await post("/api/settings", { [field]: "" });
          if (!result.ok) return toast(result.detail, true);
          drop.remove();
          $(hint).textContent = "";
          $(input).placeholder = "not configured";
          toast("Key removed.");
        });
        $(hint).append(drop);
      }
    });
  drawerBaseline = readSettings();
}

function mergeStep(step) {
  const index = state.steps.findIndex((s) => s.id === step.id);
  if (index === -1) state.steps.push(step);
  else state.steps[index] = step;
  // A new scan starts from an empty table, not after the previous one.
  if (step.id === "yara" && step.status === "running") { state.yara = []; soon(renderYara); }
  renderChain();
  if (step.id === "collect" && !state.report) renderReport();
  if (["analyse", "mft", "yara", "enrich"].includes(step.id) && step.status === "done") fetchState();
}

async function fetchState() {
  try {
    const response = await fetch("/api/state");
    const snap = await response.json();
    // Older than what the WebSocket already delivered: applying it would
    // undo newer progress.
    if (snap.seq != null && snap.seq < lastSeq) return;
    applySnapshot(snap);
  } catch (_) { /* the WebSocket will catch up */ }
}

/* ---------------- chain of custody ---------------- */
// Status of each step at the previous render: the "sealed" flash plays once,
// when a step turns done, not on every redraw of the chain.
const lastStatus = {};

function renderChain() {
  const list = $("#chainList");
  // The list is redrawn at every progress message: put the keyboard back.
  const held = document.activeElement && document.activeElement.closest
    && document.activeElement.closest("#chainList .tag");
  const focused = held && { step: held.dataset.step, cls: document.activeElement.className };
  list.innerHTML = "";

  state.steps.forEach((step) => {
    const li = document.createElement("li");
    const justSealed = step.status === "done" && lastStatus[step.id] && lastStatus[step.id] !== "done";
    lastStatus[step.id] = step.status;
    li.className = `tag is-${step.status}${justSealed ? " just-sealed" : ""}`;
    li.dataset.step = step.id;

    const top = document.createElement("div");
    top.className = "tag__top";

    const check = document.createElement("input");
    check.type = "checkbox";
    check.className = "tag__check";
    check.checked = state.selected.has(step.id);
    check.disabled = state.running;
    check.setAttribute("aria-label", `Include: ${step.label}`);
    check.addEventListener("change", () => {
      check.checked ? state.selected.add(step.id) : state.selected.delete(step.id);
      renderControls();
    });

    const label = document.createElement("span");
    label.className = "tag__label";
    label.textContent = step.label;

    const badge = document.createElement("span");
    badge.className = "tag__badge";
    badge.textContent = step.duration != null
      ? `${STATUS_LABEL[step.status]} ${step.duration}s`
      : STATUS_LABEL[step.status];

    const replay = document.createElement("button");
    replay.type = "button";
    replay.className = "tag__replay";
    replay.textContent = "↻";
    replay.title = "Run this step alone";
    replay.setAttribute("aria-label", `Run alone: ${step.label}`);
    replay.disabled = state.running;
    replay.addEventListener("click", () => run([step.id]));

    top.append(check, label, badge, replay);
    li.append(top);

    const hint = document.createElement("p");
    hint.className = "tag__hint";
    hint.textContent = step.hint + (step.admin ? " · administrator required" : "");
    li.append(hint);

    if (step.command) {
      const cmd = document.createElement("p");
      cmd.className = "tag__cmd";
      cmd.textContent = step.command;
      li.append(cmd);
    }

    if (step.message) {
      const msg = document.createElement("p");
      msg.className = "tag__msg";
      msg.textContent = step.message;
      li.append(msg);
    }

    if (step.seal) {
      const seal = document.createElement("p");
      seal.className = "tag__seal";
      const icon = document.createElement("i");
      const text = document.createElement("span");
      text.textContent = `seal ${step.seal}`;
      // What the seal actually covers — the question everyone asks first.
      seal.title = step.seal_basis
        ? `SHA-256 over the ${step.seal_basis}`
        : "SHA-256 of the execution record";
      seal.append(icon, text);
      li.append(seal);
    }

    // On the name only: a double click on the seal, a path or the tick box is
    // someone selecting text or ticking fast, and it used to start the step.
    label.addEventListener("dblclick", () => { if (!state.running) run([step.id]); });

    list.append(li);
    if (focused && focused.step === step.id) {
      const target = li.querySelector("." + focused.cls.split(" ")[0]);
      if (target && !target.disabled) target.focus({ preventScroll: true });
    }
  });
}

function renderControls() {
  $("#btnRun").disabled = state.running || state.selected.size === 0;
  $("#btnRun").textContent = state.selected.size === state.steps.length
    ? "Run the chain"
    : `Run ${state.selected.size} step${state.selected.size > 1 ? "s" : ""}`;
  $("#btnStop").disabled = !state.running;
  $("#btnReset").disabled = state.running;
  $("#btnOpenCase").disabled = state.running;

  const dot = $("#linkDot");
  if (state.running && dot.classList.contains("is-live")) {
    dot.className = "dot is-busy";
    $("#linkLabel").textContent = "run in progress";
  } else if (!state.running && dot.classList.contains("is-busy")) {
    setLink("is-live", "stream open");
  }

  // Before any analysis these exports only lead to "No report available":
  // keep them visibly and genuinely off, keyboard included.
  const hasReport = !!state.report;
  const hasResults = hasReport || !!state.system || !!state.mft || state.yara.length > 0;
  for (const [id, on] of [["#btnHtml", hasReport], ["#btnJson", hasReport],
                          ["#btnSaveCase", hasResults && !state.running]]) {
    $(id).classList.toggle("is-off", !on);
    $(id).setAttribute("aria-disabled", String(!on));
    if (on) $(id).removeAttribute("tabindex");
    else $(id).setAttribute("tabindex", "-1");
  }
}

/* ---------------- console ---------------- */
const NOISE = new Set(["out"]);

/* Logs arrive in bursts of several thousand (update-rules). They are buffered
   and the DOM is touched once per frame, as a single fragment — otherwise the
   tab freezes. */
const MAX_LINES = 1200;
let pending = [];
let flushScheduled = false;

function appendLog(event) {
  pending.push(event);
  if (pending.length > 4000) pending = pending.slice(-2000);  // extreme burst
  if (!flushScheduled) {
    flushScheduled = true;
    requestAnimationFrame(flushLogs);
  }
}

function flushLogs() {
  flushScheduled = false;
  if (!pending.length) return;

  const batch = pending;
  pending = [];

  const box = $("#console");
  const hideNoise = $("#onlyImportant").checked;
  const fragment = document.createDocumentFragment();

  for (const event of batch) {
    const level = event.level || "info";
    const line = document.createElement("div");
    line.className = `line line--${level}`;
    line.dataset.level = level;

    const time = document.createElement("span");
    time.className = "line__t";
    time.textContent = new Date(event.ts * 1000).toLocaleTimeString("en-GB", { hour12: false });

    const message = document.createElement("span");
    message.className = "line__m";
    message.textContent = event.message;

    line.append(time, message);
    if (hideNoise && NOISE.has(level)) line.hidden = true;
    fragment.append(line);
  }

  box.append(fragment);
  while (box.childElementCount > MAX_LINES) box.removeChild(box.firstChild);
  if ($("#autoScroll").checked) toEnd(box);
  if (state.route === "/log") syncSecondConsole();
}

/* The Log view reuses the same content: it is copied on display rather than
   maintaining two parallel lists. */
function syncSecondConsole() {
  const source = $("#console");
  const target = $("#console2");
  // Follow the end, unless the reader scrolled back to something.
  const position = target.scrollTop;
  const following = !target.childElementCount || atEnd(target);
  target.innerHTML = source.innerHTML;
  target.scrollTop = following ? target.scrollHeight : position;
}

const atEnd = (box) => box.scrollHeight - box.scrollTop - box.clientHeight < 24;

function toEnd(box) {
  box.dataset.moved = "1";             // ours, not the reader's
  box.scrollTop = box.scrollHeight;
}

// Scrolling back pauses "follow", returning to the end resumes it.
$("#console").addEventListener("scroll", (e) => {
  const box = e.target;
  if (box.dataset.moved) { delete box.dataset.moved; return; }
  if (box.clientHeight) $("#autoScroll").checked = atEnd(box);
});
$("#autoScroll").addEventListener("change", (e) => { if (e.target.checked) toEnd($("#console")); });

$("#onlyImportant2").addEventListener("change", (e) => {
  $("#onlyImportant").checked = e.target.checked;
  $("#onlyImportant").dispatchEvent(new Event("change"));
  syncSecondConsole();
});

$("#onlyImportant").addEventListener("change", (e) => {
  $("#onlyImportant2").checked = e.target.checked;
  document.querySelectorAll(".line").forEach((line) => {
    line.hidden = e.target.checked && NOISE.has(line.dataset.level);
  });
});

/* ---------------- verdict ---------------- */
// The header names the host from the timeline when there is one, otherwise
// from the system capture (a disk image read without a timeline yet).
function updateHostLabel() {
  const report = state.report;
  const fromTimeline = report && (report.computers || [])[0];
  const fromSystem = ((state.system || {}).host || {}).hostname;
  const differs = fromTimeline && fromSystem
    && fromTimeline[0].split(".")[0].toLowerCase() !== fromSystem.toLowerCase();
  $("#hostLabel").textContent = differs
    ? `${fromSystem} · logs name ${fromTimeline[0]} · ${report.total} events`
    : fromTimeline
      ? `${fromTimeline[0]} · ${report.total} events`
      : fromSystem || "host not identified";
}

// The number counts up to the new score while the arc fills, so a change
// (YARA landing, enrichment) is seen rather than missed. Off for reduced motion.
let scoreFrame = 0;
function showScore(target) {
  const el = $("#scoreValue");
  const from = Number(el.textContent) || 0;
  cancelAnimationFrame(scoreFrame);
  if (from === target || matchMedia("(prefers-reduced-motion: reduce)").matches) {
    el.textContent = target;
    return;
  }
  const start = performance.now();
  const step = (now) => {
    const k = Math.min(1, (now - start) / 700);
    el.textContent = Math.round(from + (target - from) * (1 - Math.pow(1 - k, 3)));
    if (k < 1) scoreFrame = requestAnimationFrame(step);
  };
  scoreFrame = requestAnimationFrame(step);
}

function renderReport() {
  const report = state.report;
  const verdict = $("#verdict");

  if (!report) {
    cancelAnimationFrame(scoreFrame);
    $("#scoreValue").textContent = "—";
    $("#gaugeArc").style.strokeDashoffset = 327;
    // A finished collection with no analysis yet is not "waiting for a
    // collection" (the image-only runs made that obvious).
    const collected = state.steps.some((s) => s.id === "collect" && s.status === "done");
    $("#verdictLine").textContent = collected
      ? "Evidence collected — build and analyse the timeline to score it."
      : "Waiting for a collection.";
    updateHostLabel();
    $("#tallies").innerHTML = "";
    $("#windowLine").textContent = "—";
    $("#spark").innerHTML = "";
    verdict.className = "verdict";
    renderAlerts();
    renderIocs();
    renderAttack();
    return;
  }

  renderVerdict();
  drawSpark(report.activity || []);
  renderAlerts();
  renderIocs();
  renderAttack();
}

function el(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function renderVerdict() {
  const report = state.report;
  const verdict = $("#verdict");
  if (!report) return;
  const score = report.risk_score || 0;
  showScore(score);
  const arc = $("#gaugeArc");
  arc.style.strokeDashoffset = 327 - (327 * score) / 100;

  const severity = score >= 70 ? "critical" : score >= 45 ? "high" : score >= 25 || !report.total ? "medium" : "clean";
  const colour = { critical: "--crit", high: "--high", medium: "--med", clean: "--ok" }[severity];
  arc.style.stroke = `var(${colour})`;
  verdict.className = `verdict sev-${severity}`;

  $("#verdictLine").textContent = report.verdict || "—";

  // The score is published with its breakdown: an analyst should be able to
  // disagree with a component rather than with an opaque number.
  const breakdown = report.score_breakdown;
  const box = $("#scoreDetail");
  box.innerHTML = "";
  if (breakdown) {
    const conf = document.createElement("span");
    conf.className = "conf conf-" + breakdown.confidence;
    conf.textContent = `confidence ${breakdown.confidence}`;
    box.append(conf);
    breakdown.components.forEach((c) => {
      const chip = document.createElement("span");
      chip.className = "scomp" + (c.value ? "" : " is-zero");
      chip.title = c.detail;
      chip.append(`${c.name} `, el("b", c.value), el("i", `/${c.max}`));
      box.append(chip);
    });
  }

  $("#tallies").innerHTML = "";
  LEVELS.forEach((level) => {
    const count = (report.levels || {})[level] || 0;
    const tally = document.createElement("div");
    tally.className = `tally ${level}`;
    tally.append(el("b", count), el("span", LEVEL_LABEL[level]));
    $("#tallies").append(tally);
  });

  updateHostLabel();
  $("#windowLine").textContent = report.first_seen
    ? `${fmt(report.first_seen)} → ${fmt(report.last_seen)} UTC`
    : "no timestamp available";

}

/* Every timestamp in UTC, with the year, as the report prints them. The
   browser's local time without a year made the same alert read differently
   on screen and on paper — and logs spanning years became ambiguous. */
function fmt(iso, seconds = false) {
  if (!iso) return "—";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const text = date.toISOString().replace("T", " ");
  return text.slice(0, seconds ? 19 : 16);
}

const CAT_COLOUR = {
  auth: "#4A9FD4", infection: "#E5484D", execution: "#F0793B",
  network: "#2FA98C", evasion: "#B36BC4", other: "#64798A",
};

/* The histogram is the whole observed window; the highlight is what the alert
   filters currently select. Seeing *when* the selected family fired is the
   question the chart should answer. */
function drawSpark(activity, highlight = null) {
  const svg = $("#spark");
  svg.innerHTML = "";
  if (!activity.length) return;

  const peak = Math.max(...activity.map(([, n]) => n), 1);
  const width = 300 / activity.length;
  const marks = highlight ? highlight.buckets : null;
  const colour = highlight ? highlight.colour : "var(--brass)";

  activity.forEach(([bucket, n], index) => {
    const height = Math.max(1.5, (n / peak) * 40);
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("x", (index * width).toFixed(2));
    rect.setAttribute("y", (44 - height).toFixed(2));
    rect.setAttribute("width", Math.max(0.8, width - 0.7).toFixed(2));
    rect.setAttribute("height", height.toFixed(2));
    if (marks) {
      rect.setAttribute("fill", marks.has(bucket) ? colour : "var(--line-soft)");
    } else {
      rect.setAttribute("fill", n >= peak * 0.65 ? "var(--brass)" : "var(--line)");
    }
    svg.append(rect);
  });

  // A tick under the busiest selected bucket: the moment to look at first.
  if (marks && marks.size) {
    let best = null;
    activity.forEach(([bucket, n], index) => {
      if (marks.has(bucket) && (!best || n > best.n)) best = { index, n };
    });
    if (best) {
      const tick = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      tick.setAttribute("x", (best.index * width).toFixed(2));
      tick.setAttribute("y", "41");
      tick.setAttribute("width", Math.max(1.2, width - 0.7).toFixed(2));
      tick.setAttribute("height", "3");
      tick.setAttribute("fill", colour);
      svg.append(tick);
    }
  }
}

/* Which time buckets the currently filtered alerts fall into, and the colour
   of the selected family when exactly one is active. */
function spark_highlight(rows) {
  if (state.route !== "/alerts" || !state.report) return null;
  // Buckets are 10 minutes, an hour, a day or a month wide depending on how
  // far back the logs go: their own length says which.
  const width = ((state.report.activity || [])[0] || [""])[0].length || 15;
  const buckets = new Set(
    rows.map((f) => (f.timestamp || "").slice(0, width)).filter(Boolean)
  );
  const selected = [...state.cats];
  const colour = selected.length === 1 ? CAT_COLOUR[selected[0]] : "var(--brass)";
  return { buckets, colour };
}

/* ---------------- alerts ---------------- */
function renderCatChips() {
  const box = $("#catChips");
  if (box.childElementCount) return;
  const counts = {};
  ((state.report && state.report.categories) || []).forEach((c) => { counts[c.id] = c.count; });

  CAT_ORDER.forEach((id) => {
    const chip = document.createElement("button");
    chip.className = "chip chip--cat" + (state.cats.has(id) ? " is-on" : "");
    chip.dataset.cat = id;
    chip.textContent = CAT_LABEL[id];
    const badge = document.createElement("i");
    badge.textContent = counts[id] ?? 0;
    chip.append(badge);
    chip.addEventListener("click", () => {
      state.cats.has(id) ? state.cats.delete(id) : state.cats.add(id);
      chip.classList.toggle("is-on");
      renderAlerts();
    });
    box.append(chip);
  });
}

function updateCatCounts() {
  const counts = {};
  ((state.report && state.report.categories) || []).forEach((c) => { counts[c.id] = c.count; });
  document.querySelectorAll("#catChips .chip--cat i").forEach((badge) => {
    badge.textContent = counts[badge.parentElement.dataset.cat] ?? 0;
  });
}

function renderAlerts() {
  const chips = $("#levelChips");
  if (!chips.childElementCount) {
    ["critical", "high", "medium"].forEach((level) => {
      const chip = document.createElement("button");
      chip.className = "chip" + (state.filters.has(level) ? " is-on" : "");
      chip.dataset.level = level;
      chip.textContent = LEVEL_LABEL[level];
      chip.addEventListener("click", () => {
        state.filters.has(level) ? state.filters.delete(level) : state.filters.add(level);
        chip.classList.toggle("is-on");
        renderAlerts();
      });
      chips.append(chip);
    });
  }

  renderCatChips();
  updateCatCounts();

  const findings = (state.report && state.report.findings) || [];
  const needle = state.search.toLowerCase();
  const rows = findings.filter((f) =>
    state.filters.has(f.level) &&
    state.cats.has(f.category || "other") &&
    (!needle || `${f.rule} ${f.details} ${f.computer} ${f.event_id} ${f.channel} ${(f.tactics || []).join(" ")}`
      .toLowerCase().includes(needle))
  );

  $("#nAlerts").textContent = findings.length;
  $("#alertCount").textContent = rows.length === findings.length
    ? `${findings.length} alert(s)`
    : `${rows.length} of ${findings.length}`;
  $("#alertEmpty").hidden = rows.length > 0;
  $("#alertEmpty").textContent = findings.length
    ? "No alert matches the filter."
    : "No alert: the timeline has not been analysed yet.";

  $("#alertTable").classList.toggle("one-host", new Set(findings.map((f) => f.computer)).size < 2);
  const body = $("#alertTable").tBodies[0];
  body.innerHTML = "";
  // The histogram is the whole window; the highlight is the current selection.
  drawSpark((state.report && state.report.activity) || [], spark_highlight(rows));

  // The table renders a window; the counts above always describe the full set.
  const visible = rows.slice(0, 1500);
  if (rows.length > visible.length) {
    $("#alertCount").textContent += ` — showing the first ${visible.length}`;
  }
  visible.forEach((f, index) => {
    const tr = document.createElement("tr");
    tr.className = "clickable";
    tr.tabIndex = 0;
    tr.append(
      cell(fmt(f.timestamp), "c-ts"),
      levelCell(f.level),
      catCell(f.category),
      ruleCell(f),
      cell(f.computer || "—", "c-detail"),
      cell(f.event_id || "—", "c-mono"),
      cell(f.details || "—", "c-detail"),
    );
    const open = () => openReader(visible, index, "alert");
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); open(); } });
    body.append(tr);
  });
}

function cell(text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text;
  return td;
}

function levelCell(level) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = `lvl lvl-${level}`;
  span.textContent = LEVEL_LABEL[level] || level;
  td.append(span);
  return td;
}

function yaraLevelCell(level) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = `lvl lvl-${level}`;
  span.textContent = YARA_LEVEL_LABEL[level] || level;
  td.append(span);
  return td;
}

function catCell(category) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = `cat cat-${category || "other"}`;
  span.textContent = CAT_SHORT[category] || "Other";
  span.title = CAT_LABEL[category] || "Other";
  td.append(span);
  return td;
}

function ruleCell(finding) {
  const td = document.createElement("td");
  td.className = "c-rule";
  td.textContent = finding.rule;
  if (finding.tactics && finding.tactics.length) {
    const wrap = document.createElement("div");
    wrap.className = "tacs";
    finding.tactics.forEach((tactic) => {
      const tag = document.createElement("span");
      tag.className = "tac";
      tag.textContent = tactic;
      wrap.append(tag);
    });
    td.append(wrap);
  }
  return td;
}

$("#yaraSearch").addEventListener("input", (e) => {
  state.yaraSearch = e.target.value.trim();
  renderYara();
});

$("#alertSearch").addEventListener("input", (e) => {
  state.search = e.target.value.trim();
  renderAlerts();
});

/* ---------------- indicators ---------------- */
function patchIoc(ioc) {
  if (!state.report) return;
  const target = state.report.iocs.find(
    (i) => i.type === ioc.type && i.value === ioc.value
  );
  if (target) Object.assign(target, ioc);
  soon(renderIocs);
}

function renderIocs() {
  const iocs = (state.report && state.report.iocs) || [];
  $("#nIocs").textContent = iocs.length;
  $("#iocCount").textContent = `${iocs.length} indicator(s)`;
  $("#iocEmpty").hidden = iocs.length > 0;

  const body = $("#iocTable").tBodies[0];
  body.innerHTML = "";

  // Indicators open in the reading pane like every other table.
  const items = iocs.map((ioc) => ({
    ...ioc,
    threat: ioc.threat || "unchecked",
    reputation: [...reputationCell(ioc).querySelectorAll(".rep > *")]
      .map((n) => n.textContent).filter((s) => s && s !== "—").join(" · "),
  }));
  iocs.forEach((ioc, index) => {
    const tr = document.createElement("tr");
    tr.className = "clickable";
    tr.tabIndex = 0;
    const open = () => openReader(items, index, "ioc");
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); open(); } });
    const verdict = ioc.threat || "unchecked";

    const verdictCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "verd verd-" + verdict.replace(/\s/g, "");
    badge.textContent = verdict;
    verdictCell.append(badge);

    tr.append(
      cell(ioc.type, "c-mono"),
      cell(ioc.value, "c-mono"),
      cell(String(ioc.count), "c-mono"),
      verdictCell,
      reputationCell(ioc),
      cell((ioc.rules || []).slice(0, 2).join(" · ") || "—", "c-detail"),
    );
    body.append(tr);
  });
}

function reputationCell(ioc) {
  const td = document.createElement("td");
  const wrap = document.createElement("div");
  wrap.className = "rep";
  const data = ioc.enrichment || {};
  const vt = data.virustotal;
  const abuse = data.abuseipdb;

  if (vt && vt.error) wrap.append(text(`VT: ${vt.error}`));
  else if (vt && vt.found === false) wrap.append(text("VT: unknown to the service"));
  else if (vt) {
    const total = (vt.malicious || 0) + (vt.harmless || 0) + (vt.undetected || 0) + (vt.suspicious || 0);
    wrap.append(text(`VT ${vt.malicious || 0}/${total || "?"}${vt.label ? " · " + vt.label : ""}`, true));
    if (vt.as_owner) wrap.append(text(vt.as_owner));
  }

  if (abuse && abuse.error) wrap.append(text(`AbuseIPDB: ${abuse.error}`));
  else if (abuse) {
    wrap.append(text(`AbuseIPDB ${abuse.score}% · ${abuse.reports} report(s)`, true));
    if (abuse.isp) wrap.append(text(`${abuse.country || "??"} · ${abuse.isp}`));
  }

  if (!wrap.childElementCount) wrap.append(text("—"));
  td.append(wrap);
  return td;
}

function text(value, strong) {
  const node = document.createElement(strong ? "b" : "span");
  node.textContent = value;
  return node;
}

/* ---------------- YARA verdicts ---------------- */
const YARA_LEVEL_LABEL = {
  critical: "alert", high: "warning", medium: "notice",
  low: "low", informational: "clean",
};

function renderYaraChips() {
  const box = $("#yaraChips");
  if (box.childElementCount) return;
  ["critical", "high", "medium", "informational"].forEach((level) => {
    const chip = document.createElement("button");
    chip.className = "chip" + (state.yaraLevels.has(level) ? " is-on" : "");
    chip.dataset.level = level;
    chip.textContent = YARA_LEVEL_LABEL[level];
    chip.addEventListener("click", () => {
      state.yaraLevels.has(level) ? state.yaraLevels.delete(level)
                                  : state.yaraLevels.add(level);
      chip.classList.toggle("is-on");
      renderYara();
    });
    box.append(chip);
  });
}

function renderYara() {
  renderYaraChips();
  const all = state.yara || [];
  const needle = state.yaraSearch.toLowerCase();
  const rows = all.filter((entry) =>
    state.yaraLevels.has(entry.level || "critical") &&
    (!needle || `${entry.message} ${entry.file} ${entry.rule} ${entry.sha256}`
      .toLowerCase().includes(needle))
  );

  $("#nYara").textContent = all.length;
  $("#yaraCount").textContent = rows.length === all.length
    ? `${all.length} verdict(s)`
    : `${rows.length} of ${all.length}`;
  $("#yaraEmpty").hidden = rows.length > 0;
  $("#yaraEmpty").textContent = all.length
    ? "No verdict matches the filter."
    : "Verdicts appear here during the scan.";

  const body = $("#yaraTable").tBodies[0];
  body.innerHTML = "";

  if (rows.length > 600) $("#yaraCount").textContent += " — showing the first 600";
  rows.slice(0, 600).forEach((alert, index) => {
    const tr = document.createElement("tr");
    tr.className = "clickable";
    tr.tabIndex = 0;
    tr.append(
      yaraLevelCell(alert.level || "critical"),
      cell(alert.message || alert.rule || "—", "c-rule"),
      cell(alert.file || "—", "c-detail"),
      cell(alert.module || "—", "c-detail"),
      // The full hash stays in the reading pane; here it would only make the
      // row unreadable.
      cell(alert.sha256 ? alert.sha256.slice(0, 16) + "…" : "—", "c-mono"),
      cell(alert.score != null ? String(alert.score) : "—", "c-mono"),
    );
    const open = () => openReader(rows, index, "yara");
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); open(); } });
    body.append(tr);
  });
}

/* ---------------- system context ---------------- */
function renderSystem() {
  const box = $("#sysgrid");
  const system = state.system;
  $("#sysEmpty").hidden = !!system;
  box.innerHTML = "";
  updateHostLabel();
  if (!system) return;

  if (system.foreign) {
    const note = document.createElement("p");
    note.className = "covgap";
    note.style.gridColumn = "1 / -1";
    note.textContent = system.foreign;
    box.append(note);
  }

  // -- machine identity
  const host = system.host || {};
  const identity = card("Machine identity");
  const dl = document.createElement("dl");
  dl.className = "kv";
  [["hostname", "Name"], ["os_name", "Operating system"], ["os_version", "Version"],
   ["domain", "Domain"], ["logon_server", "Domain controller"], ["model", "Hardware"],
   ["timezone", "Time zone"], ["install_date", "Installed on"], ["boot_time", "Booted on"],
   ["hotfix_count", "Hotfixes"]].forEach(([key, label]) => {
    if (!host[key]) return;
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    // Registry dates come as ISO strings; systeminfo dates as display text.
    dd.textContent = /^\d{4}-\d{2}-\d{2}T/.test(host[key]) ? fmt(host[key]) + " UTC" : host[key];
    dl.append(dt, dd);
  });
  identity.body.append(dl);
  box.append(identity.el);

  // -- cross-cutting findings, first because that is what gets read first
  const findings = system.findings || [];
  if (findings.length) {
    const flags = card(`Findings (${findings.length})`);
    findings.slice(0, 25).forEach((finding) => {
      const line = document.createElement("div");
      line.className = `sysfind lvl-${finding.level}`;
      const title = document.createElement("b");
      title.textContent = finding.title;
      const detail = document.createElement("span");
      detail.textContent = finding.detail;
      line.append(title, detail);
      flags.body.append(line);
    });
    box.append(flags.el);
  }

  // -- accounts
  const users = system.users || [];
  const accounts = card(`Local accounts (${users.length})`, true);
  accounts.body.append(table(
    ["Account", "Admin", "State", "Last logon", "Observations"],
    users.map((user) => [
      { text: user.name, cls: "c-rule" },
      { text: user.admin ? "yes" : "no", cls: user.admin ? "c-flag" : "" },
      { text: user.enabled === null ? "—" : (user.enabled ? "enabled" : "disabled"),
        cls: user.enabled === false ? "c-detail" : "" },
      // A domain group has no logon of its own: "never" would be wrong.
      { text: user.last_logon ? fmt(user.last_logon)
          : user.enabled === null ? "—" : "never", cls: "c-ts" },
      { text: (user.flags || []).join(" · ") || "—", cls: "c-detail" },
    ]),
    users.map((user) => () => openReader(users, users.indexOf(user), "user")),
  ));
  box.append(accounts.el);

  // -- network
  const network = system.network || {};
  const connections = system.connections || [];
  const offline = network.available === false;
  const net = card(offline
    ? "Network — not available from a disk image"
    : `Network — ${network.listening || 0} listening, ${network.established || 0} established, ` +
      `${network.flagged || 0} flagged`, true);
  if (offline) {
    // "0 listening" would read as "nothing was listening". The truth is
    // that a disk image cannot say.
    const note = document.createElement("p");
    note.className = "empty";
    note.textContent = network.note || "Sockets only exist on a running system.";
    net.body.append(note);
  } else net.body.append(table(
    ["Risk", "Proto", "Local", "Remote", "State", "Process", "Observations"],
    connections.map((c) => [
      { text: c.risk === "high" ? "high" : c.risk === "medium" ? "medium" : "—",
        cls: `c-risk risk-${c.risk}` },
      { text: c.proto, cls: "c-mono" },
      { text: `${c.local_ip}:${c.local_port ?? ""}`, cls: "c-mono" },
      { text: c.remote_ip ? `${c.remote_ip}${c.remote_port ? ":" + c.remote_port : ""}` : "—",
        cls: "c-mono" },
      { text: c.state || "—", cls: "c-detail" },
      { text: c.process || `PID ${c.pid}`, cls: "c-rule" },
      { text: (c.flags || []).join(" · ") || (c.service || "—"), cls: "c-detail" },
    ]),
    connections.map((c) => () => openReader(connections, connections.indexOf(c), "connection")),
  ));
  box.append(net.el);

  // -- autoruns, read from the registry of a disk image
  const autoruns = system.autoruns || [];
  if (autoruns.length) {
    const flaggedRuns = autoruns.filter((a) => a.risk !== "normal").length;
    const runs = card(`Autoruns — ${autoruns.length} entry(ies), ${flaggedRuns} flagged`, true);
    runs.body.append(table(
      ["Risk", "Kind", "Name", "Command", "Observations"],
      autoruns.map((a) => [
        { text: a.risk === "normal" ? "—" : a.risk, cls: `c-risk risk-${a.risk}` },
        { text: a.kind, cls: "c-detail" },
        { text: a.name, cls: "c-rule" },
        { text: a.command, cls: "c-mono" },
        { text: (a.flags || []).join(" · ") || "—", cls: "c-detail" },
      ]),
      autoruns.map((a) => () => openReader(autoruns, autoruns.indexOf(a), "autorun")),
    ));
    box.append(runs.el);
  }

  // -- logging coverage
  const coverage = system.coverage;
  if (coverage) {
    const cov = card(`Logging & audit — coverage ${coverage.score}/100 · ${coverage.verdict}`, true);

    if ((coverage.gaps || []).length) {
      const warn = document.createElement("p");
      warn.className = "covgap";
      warn.textContent = "Blind spots: " + coverage.gaps.join(" · ");
      cov.body.append(warn);
    }

    const sub = document.createElement("p");
    sub.className = "covsub";
    sub.textContent = "Event channels";
    cov.body.append(sub);
    cov.body.append(table(
      ["State", "Channel", "Importance", "Events", "Observations"],
      (coverage.channels || []).map((c) => [
        { text: c.verdict, cls: `c-risk cov-${c.verdict}` },
        { text: c.label, cls: "c-rule" },
        { text: c.importance, cls: "c-detail" },
        { text: c.records ? c.records.toLocaleString("en-GB") : "—", cls: "c-mono" },
        { text: c.comment, cls: "c-detail" },
      ]),
    ));

    const sub2 = document.createElement("p");
    sub2.className = "covsub";
    sub2.textContent = "Local audit policy";
    cov.body.append(sub2);
    const audit = coverage.audit || [];
    if (!audit.length || audit.every((a) => a.state === "unknown")) {
      // Fifteen rows of "unknown" said nothing; one sentence says why.
      const note = document.createElement("p");
      note.className = "empty";
      note.textContent = system.source === "image"
        ? "Not captured: the audit policy is read with auditpol on a live host, not from a disk image."
        : "Not captured: auditpol did not answer (it needs an elevated console).";
      cov.body.append(note);
    } else {
      cov.body.append(table(
        ["State", "Subcategory", "Importance"],
        audit.map((a) => [
          { text: a.state, cls: a.state === "unknown" ? "c-risk"
            : `c-risk cov-${a.state === "disabled" ? "missing" : "active"}` },
          { text: a.label, cls: "c-rule" },
          { text: a.importance, cls: "c-detail" },
        ]),
      ));
    }
    box.append(cov.el);
  }

  // -- disk root
  const roots = system.root_entries || [];
  const disk = card(`Root ${system.root_path || "C:\\"} — ${roots.length} flagged entry(ies)`, true);
  if (roots.length) {
    disk.body.append(table(
      ["Risk", "Path", "Type", "Created", "Observations"],
      roots.map((entry) => [
        { text: entry.risk === "high" ? "high" : "medium", cls: `c-risk risk-${entry.risk}` },
        { text: entry.path, cls: "c-mono" },
        { text: entry.kind, cls: "c-detail" },
        { text: entry.created ? fmt(entry.created) : "—", cls: "c-ts" },
        { text: (entry.flags || []).join(" · "), cls: "c-detail" },
      ]),
      roots.map((entry) => () => openReader(roots, roots.indexOf(entry), "root")),
    ));
  } else {
    const ok = document.createElement("p");
    ok.className = "empty";
    ok.textContent = "Nothing unusual at the disk root.";
    disk.body.append(ok);
  }
  box.append(disk.el);
}

function card(title, wide) {
  const el = document.createElement("section");
  el.className = "panel syscard" + (wide ? " syscard--wide" : "");
  const head = document.createElement("header");
  head.className = "panel__head";
  const h = document.createElement("h2");
  h.className = "eyebrow";
  h.textContent = title;
  head.append(h);
  const body = document.createElement("div");
  body.className = "syscard__body";
  el.append(head, body);
  return { el, body };
}

function table(headers, rows, handlers) {
  const wrap = document.createElement("div");
  wrap.className = "tablewrap";
  const tableEl = document.createElement("table");
  tableEl.className = "grid";

  const thead = document.createElement("thead");
  const headRow = document.createElement("tr");
  headers.forEach((label) => {
    const th = document.createElement("th");
    th.textContent = label;
    headRow.append(th);
  });
  thead.append(headRow);

  const tbody = document.createElement("tbody");
  rows.forEach((cells, index) => {
    const tr = document.createElement("tr");
    cells.forEach((c) => tr.append(cell(c.text, c.cls)));
    if (handlers && handlers[index]) {
      tr.className = "clickable";
      tr.tabIndex = 0;
      tr.addEventListener("click", handlers[index]);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); handlers[index](); } });
    }
    tbody.append(tr);
  });

  tableEl.append(thead, tbody);
  wrap.append(tableEl);
  return wrap;
}

/* ---------------- reading pane ---------------- */
const READER_LABELS = {
  timestamp: "Timestamp", level: "Level", rule: "Rule", computer: "Machine",
  channel: "Channel", event_id: "Event ID", tactics: "ATT&CK tactics",
  category: "Family", details: "Detail", message: "Detection", file: "File",
  module: "Module", score: "Score", sha256: "SHA-256", raw: "Raw line",
  name: "Name", enabled: "Enabled", admin: "Administrator", sid: "SID",
  last_logon: "Last logon", created: "Created", description: "Description",
  flags: "Observations", proto: "Protocol", local_ip: "Local address",
  local_port: "Local port", remote_ip: "Remote address", remote_port: "Remote port",
  state: "State", pid: "PID", process: "Process", service: "Service",
  risk: "Risk", path: "Path", kind: "Type", age_days: "Age (days)",
  command: "Command", location: "Location", user: "User",
  type: "Type", value: "Value", count: "Seen", threat: "Verdict",
  reputation: "Reputation", rules: "Rules",
  why: "Why", deleted: "Deleted", size: "Size", near: "Close alert", origin: "Downloaded from",
  streams: "Streams", other_paths: "Other paths", record: "$MFT record", when: "Deleted on",
  name_created: "Created, recorded by Windows", modified: "Modified", changed: "Record changed",
  Path: "Path", State: "State", Type: "Type", Size: "Size", NameCreated: "Created, recorded by Windows",
  Created: "Created, as shown", Modified: "Modified", RecordChanged: "Record changed",
  Accessed: "Accessed", DownloadedFrom: "Downloaded from", Streams: "Streams", OtherPaths: "Other paths",
  Record: "$MFT record", Sequence: "Sequence", Links: "Links",
};
const READER_DATES = new Set(["last_logon", "created", "name_created", "modified", "changed", "when",
  "NameCreated", "Created", "Modified", "RecordChanged", "Accessed"]);

const READER_VIEWS = {
  alert: { kind: "Timeline alert", title: ["rule", "message"],
           order: ["timestamp", "level", "category", "rule", "computer", "channel",
                   "event_id", "tactics"] },
  yara: { kind: "YARA verdict", title: ["message", "rule"],
          order: ["level", "message", "file", "module", "rule", "score", "sha256"] },
  user: { kind: "Local account", title: ["name"],
          order: ["name", "enabled", "admin", "sid", "last_logon", "created",
                  "description", "flags"] },
  connection: { kind: "Network socket", title: ["process"],
                order: ["risk", "proto", "state", "local_ip", "local_port",
                        "remote_ip", "remote_port", "process", "pid", "service",
                        "flags"] },
  root: { kind: "Disk root entry", title: ["path", "name"],
          order: ["risk", "path", "kind", "created", "age_days", "flags"] },
  ioc: { kind: "Indicator", title: ["value"],
         order: ["type", "value", "count", "threat", "reputation", "rules"] },
  file: { kind: "File", title: ["name", "path"],
          order: ["risk", "why", "path", "deleted", "size", "near", "name_created", "created", "modified",
                  "changed", "origin", "streams", "other_paths", "record"] },
  artefact: { kind: "Trace on the disk", title: ["value"],
              order: ["value", "path", "deleted", "when", "size", "created", "modified", "user", "record"] },
  entry: { kind: "File table entry", title: ["Path"],
           order: ["Path", "State", "Type", "Size", "NameCreated", "Created", "Modified", "RecordChanged",
                   "Accessed", "DownloadedFrom", "Streams", "OtherPaths", "Record", "Sequence", "Links"] },
  autorun: { kind: "Autorun", title: ["name"],
             order: ["risk", "kind", "name", "command", "location", "user", "flags"] },
};

function openReader(list, index, kind) {
  // Remember the row so Close puts the keyboard back where it was.
  const origin = $("#reader").hidden ? document.activeElement : state.reader.origin;
  state.reader = { list, index, kind, origin };
  $("#reader").hidden = false;
  document.body.style.overflow = "hidden";
  // Tab stays inside the pane while it is open.
  behindReader().forEach((node) => { node.inert = true; });
  drawReader();
  $("#readerClose").focus();
}

const behindReader = () => [...document.body.children].filter((n) => n.id !== "reader" && n.tagName !== "SCRIPT");

function closeReader() {
  $("#reader").hidden = true;
  behindReader().forEach((node) => { node.inert = false; });
  document.body.style.overflow = "";
  const origin = state.reader && state.reader.origin;
  if (origin && origin.isConnected) origin.focus();
}

function drawReader() {
  const { list, index, kind } = state.reader;
  const item = list[index];
  if (!item) return closeReader();

  const view = READER_VIEWS[kind] || READER_VIEWS.alert;
  $("#readerKind").textContent = view.kind;
  $("#readerTitle").textContent =
    view.title.map((k) => item[k]).find(Boolean) || "Untitled";
  $("#readerPos").textContent = `${index + 1} / ${list.length}`;
  $("#readerPrev").disabled = index === 0;
  $("#readerNext").disabled = index === list.length - 1;

  const body = $("#readerBody");
  body.innerHTML = "";

  const main = document.createElement("dl");
  for (const key of view.order) {
    let value = item[key];
    if (value == null || value === "" || (Array.isArray(value) && !value.length)) continue;
    if (Array.isArray(value)) value = value.join(" · ");
    if (typeof value === "boolean") value = value ? "yes" : "no";
    if (key === "level") value = LEVEL_LABEL[value] || value;
    if (key === "category") value = CAT_LABEL[value] || value;
    if (key === "timestamp") value = `${fmt(value)}   (${item[key]})`;
    if (READER_DATES.has(key)) {
      value = kind === "file" || kind === "entry" || kind === "artefact" ? `${fmt(value, true)}   (${value})` : fmt(value);
    }
    if (key === "size" || key === "Size") value = `${size(value)} (${Number(value).toLocaleString("en-GB")} bytes)`;
    const label = kind === "file" && key === "created" ? "Created, as shown" : READER_LABELS[key] || key;
    main.append(field(label, String(value)));
  }
  body.append(main);

  // The raw detail earns its place: that is where paths, command lines and
  // hashes hide.
  const detail = item.details || item.raw || item.content;
  if (detail) {
    body.append(sectionTitle(item.details ? "Event detail" : item.raw ? "Raw line" : "Text of the file"));
    const dl = document.createElement("dl");
    dl.append(field("Content", detail, true));
    body.append(dl);
  }

  // Additional fields returned by THOR, none of them dropped.
  if (item.fields && Object.keys(item.fields).length) {
    body.append(sectionTitle("THOR fields"));
    const dl = document.createElement("dl");
    Object.entries(item.fields).forEach(([k, v]) => dl.append(field(k, String(v))));
    body.append(dl);
  }
}

function field(label, value, long) {
  const wrap = document.createElement("div");
  wrap.className = "rfield";
  const dt = document.createElement("dt");
  dt.textContent = label;
  const dd = document.createElement("dd");
  if (long) dd.className = "long";
  dd.textContent = value;
  wrap.append(dt, dd);
  return wrap;
}

function sectionTitle(text) {
  const h = document.createElement("p");
  h.className = "reader__section";
  h.textContent = text;
  return h;
}

function moveReader(delta) {
  const next = state.reader.index + delta;
  if (next < 0 || next >= state.reader.list.length) return;
  state.reader.index = next;
  drawReader();
}

$("#readerPrev").addEventListener("click", () => moveReader(-1));
$("#readerNext").addEventListener("click", () => moveReader(1));
$("#readerClose").addEventListener("click", closeReader);
$("#reader").addEventListener("click", (e) => { if (e.target.id === "reader") closeReader(); });

$("#readerCopy").addEventListener("click", async () => {
  const item = state.reader.list[state.reader.index];
  const text = JSON.stringify(item, null, 2);
  try {
    await navigator.clipboard.writeText(text);
    $("#readerCopy").textContent = "Copied";
    setTimeout(() => { $("#readerCopy").textContent = "Copy"; }, 1400);
  } catch (_) {
    // Clipboard refused (insecure page): select the text instead.
    const range = document.createRange();
    range.selectNodeContents($("#readerBody"));
    getSelection().removeAllRanges();
    getSelection().addRange(range);
  }
});

document.addEventListener("keydown", (e) => {
  if ($("#reader").hidden) {
    if (e.key === "Escape" && !$("#drawer").hidden && !$("#ask").open) {
      e.preventDefault();               // or this same key closes the question it opens
      closeDrawer();
    }
    return;
  }
  if (e.key === "Escape") closeReader();
  if (e.key === "ArrowLeft") moveReader(-1);
  if (e.key === "ArrowRight") moveReader(1);
});

/* ---------------- overview ---------------- */
function renderOverview() {
  const box = $("#overview");
  box.innerHTML = "";
  const report = state.report;

  if (!report) {
    const empty = document.createElement("p");
    empty.className = "empty";
    empty.textContent = "Analysing the timeline will populate this view.";
    box.append(empty);
    return;
  }

  const cats = (report.categories || []).filter((c) => c.count > 0);
  const peak = Math.max(...cats.map((c) => c.count), 1);

  cats.forEach((cat) => {
    const row = document.createElement("div");
    row.className = "tacrow";
    const top = document.createElement("div");
    top.className = "tacrow__top";
    const label = document.createElement("b");
    label.textContent = CAT_LABEL[cat.id] || cat.label;
    const count = document.createElement("span");
    count.textContent = `${cat.count} alert${cat.count > 1 ? "s" : ""}`;
    top.append(label, count);
    const bar = document.createElement("div");
    bar.className = "tacrow__bar";
    const fill = document.createElement("i");
    fill.className = `fill-${cat.id}`;
    fill.style.width = `${(cat.count / peak) * 100}%`;
    bar.append(fill);
    row.append(top, bar);
    const show = () => {
      state.cats = new Set([cat.id]);
      $("#catChips").innerHTML = "";
      navigate("/alerts");
    };
    row.classList.add("clickable");
    row.tabIndex = 0;
    row.setAttribute("role", "link");
    row.addEventListener("click", show);
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); show(); } });
    box.append(row);
  });

  if (state.system) {
    const findings = state.system.findings || [];
    const note = document.createElement("p");
    note.className = "overview__note";
    note.textContent = findings.length
      ? `${findings.length} finding(s) on the system context — see the System view.`
      : "System context captured, nothing flagged.";
    box.append(note);
  }
}

/* ---------------- files ($MFT) ---------------- */
const RISK_LABEL = { high: "high", medium: "medium", low: "low" };

function chip(label, count, on, click, data) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "chip" + (on ? " is-on" : "");
  button.setAttribute("aria-pressed", String(on));
  Object.assign(button.dataset, data);
  button.textContent = label;
  if (count != null) button.append(el("i", Number(count).toLocaleString("en-GB")));
  button.addEventListener("click", click);
  return button;
}

function rowOf(cells, open) {
  const tr = document.createElement("tr");
  tr.append(...cells);
  tr.className = "clickable";
  tr.tabIndex = 0;
  tr.addEventListener("click", open);
  tr.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); open(); } });
  return tr;
}

function pathCell(path, deleted) {
  const td = cell(path || "—", "c-mono");
  if (deleted) {
    const mark = el("span", "deleted");
    mark.className = "gone";
    td.append(mark);
  }
  return td;
}

const size = (bytes) => {
  if (bytes == null || bytes === "") return "—";
  let value = Number(bytes);
  for (const unit of ["B", "KB", "MB", "GB"]) {
    if (value < 1024 || unit === "GB") return `${value < 10 && unit !== "B" ? value.toFixed(1) : Math.round(value)} ${unit}`;
    value /= 1024;
  }
};

function renderFiles() {
  const mft = state.mft;
  $("#filesEmpty").hidden = !!mft;
  $("#filesBody").hidden = !mft;
  $("#nFiles").textContent = mft ? mft.total_findings : 0;
  if (!mft) {
    $("#mftResults").hidden = true;
    $("#mftCount").textContent = "";
    return;
  }

  const n = (value) => Number(value).toLocaleString("en-GB");
  $("#filesIntro").textContent = `${n(mft.records)} entries read from the $MFT, ${n(mft.deleted)} of them deleted.`
    + (mft.formatted ? ` The disk was formatted on ${fmt(mft.formatted)} UTC.` : "")
    + " “Created” is the date Windows recorded for itself, much harder to fake than the one Explorer shows.";

  const counts = {};
  mft.findings.forEach((f) => { counts[f.risk] = (counts[f.risk] || 0) + 1; });
  $("#riskChips").innerHTML = "";
  Object.keys(RISK_LABEL).forEach((risk) => $("#riskChips").append(
    chip(RISK_LABEL[risk], counts[risk] || 0, state.risks.has(risk), () => {
      state.risks.has(risk) ? state.risks.delete(risk) : state.risks.add(risk);
      renderFiles();
      $(`#riskChips [data-level=${risk}]`).focus();
    }, { level: risk })));

  const needle = state.fileSearch.toLowerCase();
  const rows = mft.findings.filter((f) => state.risks.has(f.risk)
    && (!needle || `${f.path} ${(f.why || []).join(" ")} ${f.near} ${f.origin}`.toLowerCase().includes(needle)));
  $("#fileCount").textContent = (rows.length === mft.findings.length
    ? `${n(mft.total_findings)} file(s)` : `${n(rows.length)} of ${n(mft.total_findings)}`)
    + (rows.length > 600 ? " — showing the first 600" : "");
  $("#fileEmpty").hidden = rows.length > 0;
  $("#fileEmpty").textContent = mft.findings.length
    ? "No file matches the filter."
    : "No file stands out by its name, place, dates or streams. The search below covers every file.";
  const body = $("#fileTable").tBodies[0];
  body.innerHTML = "";
  rows.slice(0, 600).forEach((f, index) => body.append(rowOf([
    levelCell(f.risk), cell(f.name_created ? fmt(f.name_created, true) : "—", "c-ts"),
    pathCell(f.path, f.deleted), cell((f.why || []).join(" · "), "c-detail"), cell(f.near || "—", "c-detail"),
  ], () => openReader(rows, index, "file"))));

  renderArtefacts();
}

function renderArtefacts() {
  const groups = state.mft.artefacts || [];
  if (!groups.some((g) => g.id === state.artefact)) {
    state.artefact = (groups.find((g) => g.total) || groups[0] || {}).id;
  }
  const box = $("#artefactChips");
  box.innerHTML = "";
  groups.forEach((g) => box.append(chip(g.title, g.total, g.id === state.artefact, () => {
    state.artefact = g.id;
    renderArtefacts();
    $(`#artefactChips [data-artefact=${g.id}]`).focus();
  }, { artefact: g.id })));
  const group = groups.find((g) => g.id === state.artefact);
  if (!group) return;
  $("#artefactAbout").textContent = group.about;
  $("#artefactColumn").textContent = group.column;
  $("#artefactCount").textContent = group.rows.length < group.total
    ? `the ${group.rows.length} most recent of ${group.total.toLocaleString("en-GB")}` : `${group.total}`;
  $("#artefactEmpty").hidden = group.rows.length > 0;
  const body = $("#artefactTable").tBodies[0];
  body.innerHTML = "";
  group.rows.forEach((r, index) => body.append(rowOf([
    cell(fmt(r.when || (group.id === "executed" ? r.modified : r.created), true), "c-ts"),
    cell(r.value, "c-rule"), pathCell(r.path, r.deleted), cell(r.user || "—", "c-detail"),
  ], () => openReader(group.rows, index, "artefact"))));
}

$("#fileSearch").addEventListener("input", (e) => {
  state.fileSearch = e.target.value.trim();
  renderFiles();
});

let searchRun = 0;
$("#mftForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const mine = ++searchRun;
  $("#mftCount").textContent = "Searching…";
  const query = new URLSearchParams({
    q: $("#mftWords").value.trim(), state: $("#mftState").value,
    since: $("#mftSince").value, until: $("#mftUntil").value,
  });
  const result = await api(`/api/mft/search?${query}`);
  if (mine !== searchRun) return;       // a later search was started meanwhile
  if (!result.ok) {
    $("#mftCount").textContent = "";
    return toast(result.detail, true);
  }
  const { rows, total } = result.data;
  $("#mftCount").textContent = !total ? "No file matches."
    : rows.length < total ? `the ${rows.length} most recent of ${total.toLocaleString("en-GB")}` : `${total} file(s)`;
  $("#mftResults").hidden = !rows.length;
  const body = $("#mftTable").tBodies[0];
  body.innerHTML = "";
  rows.forEach((r, index) => body.append(rowOf([
    cell(r.State, r.State === "deleted" ? "c-flag" : "c-detail"),
    cell(fmt(r.NameCreated, true), "c-ts"), cell(fmt(r.Modified, true), "c-ts"),
    cell(r.Type === "folder" ? "folder" : size(r.Size), "c-mono"), pathCell(r.Path),
  ], () => openReader(rows, index, "entry"))));
});

/* ---------------- ATT&CK ---------------- */
function renderAttack() {
  const tactics = (state.report && state.report.tactics) || [];
  const box = $("#attack");
  box.innerHTML = "";
  $("#attackEmpty").hidden = tactics.length > 0;
  if (!tactics.length) return;

  const peak = Math.max(...tactics.map(([, n]) => n), 1);
  tactics.forEach(([name, count]) => {
    const row = document.createElement("div");
    row.className = "tacrow";
    const top = document.createElement("div");
    top.className = "tacrow__top";
    top.append(el("b", name), el("span", `${count} event${count > 1 ? "s" : ""}`));
    const bar = document.createElement("div");
    bar.className = "tacrow__bar";
    const fill = document.createElement("i");
    fill.style.width = `${(count / peak) * 100}%`;
    bar.append(fill);
    row.append(top, bar);
    box.append(row);
  });
}

/* ---------------- summary ---------------- */
function renderAi() {
  const ai = state.ai;
  const box = $("#aiReport");
  $("#aiEmpty").hidden = !!ai;
  box.innerHTML = "";
  if (!ai) return;

  const lead = document.createElement("p");
  lead.className = "report__lead";
  lead.textContent = ai.verdict || "—";
  box.append(lead);

  const by = document.createElement("p");
  by.className = "report__by";
  by.textContent = `confidence ${ai.confidence || "n/a"} · written by ${ai.generated_by || "?"}`;
  box.append(by);

  if (ai.note) {
    const note = document.createElement("p");
    note.className = "report__note";
    note.textContent = ai.note;
    box.append(note);
  }

  if (ai.summary) box.append(section("Summary", paragraph(ai.summary)));
  if (ai.attack_story?.length) box.append(section("Probable sequence", list(ai.attack_story, "ol")));

  if (Array.isArray(ai.key_findings) && ai.key_findings.length) {
    const ul = document.createElement("ul");
    ai.key_findings.forEach((item) => {
      const li = document.createElement("li");
      const strong = document.createElement("strong");
      strong.textContent = typeof item === "string" ? item : item.title || "";
      li.append(strong, document.createTextNode(item.why ? ` — ${item.why}` : ""));
      ul.append(li);
    });
    box.append(section("Key findings", ul));
  }

  if (Array.isArray(ai.iocs_to_block) && ai.iocs_to_block.length) {
    const ul = document.createElement("ul");
    ai.iocs_to_block.forEach((item) => {
      const li = document.createElement("li");
      const code = document.createElement("strong");
      code.textContent = typeof item === "string" ? item : item.value || "";
      li.append(code, document.createTextNode(typeof item === "string" ? ""
        : ` (${item.type || "?"})${item.reason ? ` — ${item.reason}` : ""}`));
      ul.append(li);
    });
    box.append(section("Block immediately", ul));
  }

  // What could not be seen weighs on every line above; it was only in the report.
  if (ai.evidence_gaps?.length) box.append(section("Evidence gaps", list(ai.evidence_gaps, "ul")));
  if (ai.containment?.length) box.append(section("Immediate containment", list(ai.containment, "ol")));
  if (ai.next_steps?.length) box.append(section("Next steps", list(ai.next_steps, "ol")));
  if (ai.false_positive_risk) {
    const wrap = document.createElement("div");
    wrap.className = "block";
    wrap.append(paragraph(ai.false_positive_risk));
    box.append(section("False-positive risk", wrap));
  }
}

function section(title, node) {
  const fragment = document.createDocumentFragment();
  const heading = document.createElement("h3");
  heading.textContent = title;
  fragment.append(heading, node);
  return fragment;
}

function paragraph(value) {
  const p = document.createElement("p");
  p.textContent = value;
  return p;
}

function list(values, tag) {
  const el = document.createElement(tag);
  // The model may return a string where a list is expected: absorb it.
  (Array.isArray(values) ? values : [values]).forEach((value) => {
    const li = document.createElement("li");
    li.textContent = typeof value === "string" ? value : JSON.stringify(value);
    el.append(li);
  });
  return el;
}

/* ---------------- actions ---------------- */
let starting = false;

async function run(steps) {
  if (starting) return;                 // a double click is one click
  starting = true;
  try {
    // What is on screen is what runs: settings typed but not saved used to be
    // ignored, and the chain read the previous evidence without a word.
    if (!$("#drawer").hidden && drawerChanged() && !(await saveSettings())) return;
    const chosen = steps || state.steps.filter((s) => state.selected.has(s.id)).map((s) => s.id);
    if (state.imported && chosen.includes("collect")) {
      const go = await ask("Start a new case here?",
        `The case on screen was opened from a file${state.imported.host ? ` (${state.imported.host})` : ""}. `
        + "Collecting reads other evidence, so its results are cleared. The file itself is not touched.",
        [{ label: "Cancel", value: false }, { label: "Clear and collect", value: true, main: true }]);
      if (!go) return;
    }
    const result = await post("/api/run", { steps: chosen });
    if (!result.ok) {
      toast(`Not started: ${result.detail}`, true);
      appendLog({ ts: Date.now() / 1000, level: "error", message: `Run refused: ${result.detail}` });
    }
  } finally {
    starting = false;
  }
}

$("#btnRun").addEventListener("click", () => run());
$("#btnStop").addEventListener("click", async () => {
  const result = await post("/api/cancel");
  if (!result.ok) toast(result.detail, true);
});

const hasResults = () => !!(state.report || state.system || state.mft || state.ai || state.yara.length);

async function reset() {
  const result = await post("/api/reset");
  if (!result.ok) { toast(result.detail, true); return false; }
  $("#console").innerHTML = "";
  $("#catChips").innerHTML = "";
  $("#yaraChips").innerHTML = "";
  applySnapshot(result.data);
  if (state.route === "/log") syncSecondConsole();
  return true;
}

$("#btnReset").addEventListener("click", async () => {
  if (hasResults() && !(await ask("Clear the results on screen?",
    "Alerts, indicators, files and summary are removed from the console. Files already written in the "
    + "workspace stay there. Use Save case first to keep them in one file.",
    [{ label: "Cancel", value: false }, { label: "Clear", value: true, main: true }]))) return;
  reset();
});

/* ---------------- save and open a case ---------------- */
$("#btnSaveCase").addEventListener("click", async (e) => {
  e.preventDefault();
  if (e.currentTarget.classList.contains("is-off")) return;
  toast("Preparing the case file…");
  let response;
  try { response = await fetch("/api/case/export"); } catch (_) { response = null; }
  if (!response || !response.ok) {
    const error = response ? await response.json().catch(() => ({})) : {};
    return toast(error.detail || "Kage does not answer. Is its window still open?", true);
  }
  const link = document.createElement("a");
  link.href = URL.createObjectURL(await response.blob());
  const named = /filename\*=UTF-8''([^;]+)/.exec(response.headers.get("Content-Disposition") || "");
  link.download = named ? decodeURIComponent(named[1]) : "case.kage";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
  toast(`${link.download} saved. On the other computer: Open case.`);
});

$("#btnOpenCase").addEventListener("click", () => $("#caseFile").click());
$("#caseFile").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  e.target.value = "";                  // the same file can be chosen again
  if (!file) return;
  if (hasResults() && !(await ask("Replace the case on screen?",
    `${file.name} takes the place of the results shown now. Use Save case first to keep them.`,
    [{ label: "Cancel", value: false }, { label: "Open it", value: true, main: true }]))) return;
  toast(`Opening ${file.name}…`);
  const result = await api("/api/case/import", {
    method: "POST", headers: { "Content-Type": "application/x-kage-case" }, body: file,
  });
  if (!result.ok) return toast(`Not opened: ${result.detail}`, true);
  $("#catChips").innerHTML = "";
  $("#yaraChips").innerHTML = "";
  await fetchState();
  toast(`Case opened${result.data.host ? `, collected on ${result.data.host}` : ""}.`);
});

/* ---------------- settings drawer ---------------- */
let drawerBaseline = null;
const drawerChanged = () => JSON.stringify(readSettings()) !== JSON.stringify(drawerBaseline);

function showDrawer(open) {
  $("#drawer").hidden = !open;
  $("#btnSettings").setAttribute("aria-expanded", String(open));
  $("#settingsError").hidden = true;
}

function openDrawer() {
  if (state.settings) applySettings(state.settings, true);
  demoBefore = null;
  showDrawer(true);
  $("#setCase").focus({ preventScroll: true });
}

async function closeDrawer() {
  if (drawerChanged()) {
    const choice = await ask("Save the changes?", "Settings were changed but not saved.", [
      { label: "Keep editing", value: "stay" }, { label: "Discard", value: "drop" },
      { label: "Save", value: "save", main: true }]);
    if (choice === "save") return void saveSettings();
    if (choice !== "drop") return;
  }
  showDrawer(false);
  if (state.settings) applySettings(state.settings, true);
  $("#btnSettings").focus({ preventScroll: true });
}

$("#btnSettings").addEventListener("click", () => ($("#drawer").hidden ? openDrawer() : closeDrawer()));
$("#btnCancelSettings").addEventListener("click", () => {
  showDrawer(false);
  if (state.settings) applySettings(state.settings, true);
});

// Choosing real evidence with the demo box still ticked (the default on Linux)
// ran the demo and showed its made-up intrusion. Going back to the default
// source puts the box back as it was.
let demoBefore = null;
$("#setLogsSource").addEventListener("change", () => {
  showSourceFields();
  const box = $("#setDemo");
  if ($("#setLogsSource").value !== "collector") {
    demoBefore ??= box.checked;
    box.checked = false;
  } else if (demoBefore !== null) {
    box.checked = demoBefore;
    demoBefore = null;
  }
});

// Saves first (the test uses the saved settings), then asks the host who it is.
$("#btnRemoteTest").addEventListener("click", async () => {
  const out = $("#remoteTestResult");
  out.className = "";
  out.textContent = "Connecting…";
  const payload = {
    logs_source: "remote",
    remote_host: $("#setRemoteHost").value.trim(),
    remote_user: $("#setRemoteUser").value.trim(),
    remote_ssl: $("#setRemoteSsl").checked,
  };
  const password = $("#setRemotePassword").value;
  if (password) payload.remote_password = password;
  const saved = await post("/api/settings", payload);
  if (saved.ok) {
    $("#setRemotePassword").value = "";
    $("#setRemotePassword").placeholder = saved.data.remote_password_set ? "set for this session" : "not set";
    delete payload.remote_password;
    drawerBaseline = { ...drawerBaseline, ...payload };
  }
  const response = saved.ok ? await post("/api/remote/test") : saved;
  const data = response.data || {};
  if (response.ok && data.admin) {
    out.className = "is-ok";
    out.textContent = `✔ ${data.hostname} · ${data.os || "Windows"} · administrator · ${data.transport}`;
  } else if (response.ok) {
    out.className = "is-bad";
    out.textContent = `${data.hostname} answered, but without administrator rights`;
  } else {
    out.className = "is-bad";
    out.textContent = response.detail;
  }
});

function readSettings() {
  const payload = {
    workspace: $("#setWorkspace").value.trim(),
    case_name: $("#setCase").value.trim() || "CASE-001",
    analyst: $("#setAnalyst").value.trim(),
    // Empty means "the provider's default model", never a Claude model name
    // sent to Groq or Mistral.
    ai_model: $("#setModel").value.trim(),
    ai_provider: $("#setProvider").value,
    ai_base_url: $("#setBaseUrl").value.trim(),
    enrich_limit: Math.max(0, Number($("#setLimit").value) || 0),
    logs_source: $("#setLogsSource").value,
    cylr_args: $("#setCylrArgs").value.trim() || "-v",
    thor_args: $("#setThorArgs").value.trim() || $("#setThorArgs").placeholder,
    yara_path: $("#setYaraPath").value.trim(),
    mft_path: $("#setMftPath").value.trim().replace(/^"(.*)"$/, "$1"),
    thor_timeout_min: Number($("#setThorTimeout").value) || 0,
    logs_path: $("#setLogsPath").value.trim().replace(/^"(.*)"$/, "$1"),
    image_path: $("#setImagePath").value.trim().replace(/^"(.*)"$/, "$1"),
    image_files_mb: Math.max(0, Number($("#setImageBudget").value) || 0),
    remote_host: $("#setRemoteHost").value.trim(),
    remote_user: $("#setRemoteUser").value.trim(),
    remote_ssl: $("#setRemoteSsl").checked,
    demo_mode: $("#setDemo").checked,
  };
  // A field left empty keeps the key already stored server-side.
  for (const [key, sel] of Object.entries(SECRETS)) {
    const value = $(sel).value.trim();
    if (value) payload[key] = value;
  }
  return payload;
}

async function saveSettings() {
  const payload = readSettings();
  let clear = false;
  // The results on screen would silently take the new name.
  if (hasResults() && !state.running && state.settings && payload.case_name !== state.settings.case_name) {
    const answer = await ask(`Rename the case to ${payload.case_name}?`,
      `The results on screen belong to ${state.settings.case_name}.`, [
        { label: "Cancel", value: "stay" },
        { label: "New case, clear the results", value: "new" },
        { label: "Same case, new name", value: "rename", main: true }]);
    if (!answer || answer === "stay") return false;
    clear = answer === "new";
  }
  const result = await post("/api/settings", payload);
  if (!result.ok) {
    // A refused value used to leave the drawer open with no explanation.
    $("#settingsError").textContent = `Not saved — ${result.detail}`;
    $("#settingsError").hidden = false;
    return false;
  }
  Object.values(SECRETS).forEach((sel) => { $(sel).value = ""; });
  applySettings(result.data, true);
  showDrawer(false);
  return clear ? reset() : true;
}

$("#btnSaveSettings").addEventListener("click", saveSettings);
$("#drawer").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.matches("input:not([type=checkbox])")) { e.preventDefault(); saveSettings(); }
});

/* ---------------- elapsed timer ---------------- */
setInterval(() => {
  if (!state.startedAt) return;
  const end = state.running ? Date.now() : (state.finishedAt || Date.now());
  const seconds = Math.max(0, Math.floor((end - state.startedAt) / 1000));
  const mm = String(Math.floor(seconds / 60)).padStart(2, "0");
  const ss = String(seconds % 60).padStart(2, "0");
  $("#clockLabel").textContent = `${mm}:${ss}`;
}, 1000);

const landing = location.pathname;
navigate(landing === "/settings" ? "/" : landing, false);
loadProviders().then(fetchState).then(() => { if (landing === "/settings") navigate(landing); });
connect();
