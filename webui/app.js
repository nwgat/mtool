(() => {
  const state = {
    files: [],
    lastEtag: null,
    toastTimer: null,
  };

  const els = {
    sseBadge: document.getElementById("sse-badge"),
    sseLabel: document.getElementById("sse-label"),
    refreshBtn: document.getElementById("refresh-btn"),
    themeBtn: document.getElementById("theme-btn"),
    errorBanner: document.getElementById("error-banner"),
    statFiles: document.getElementById("stat-files"),
    statSize: document.getElementById("stat-size"),
    statPending: document.getElementById("stat-pending"),
    statClients: document.getElementById("stat-clients"),
    statUptime: document.getElementById("stat-uptime"),
    searchInput: document.getElementById("search-input"),
    folderFilter: document.getElementById("folder-filter"),
    sortSelect: document.getElementById("sort-select"),
    tbody: document.getElementById("file-tbody"),
    showingLabel: document.getElementById("showing-label"),
    lastUpdated: document.getElementById("last-updated"),
    toast: document.getElementById("toast"),
  };

  function initTheme() {
    const saved = localStorage.getItem("mtool-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
    els.themeBtn.addEventListener("click", () => {
      const next =
        document.documentElement.getAttribute("data-theme") === "light"
          ? "dark"
          : "light";
      document.documentElement.setAttribute("data-theme", next);
      localStorage.setItem("mtool-theme", next);
    });
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "—";
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, i);
    return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
  }

  function formatDuration(sec) {
    if (!Number.isFinite(sec) || sec < 0) return "—";
    if (sec < 60) return `${Math.floor(sec)}s`;
    const m = Math.floor(sec / 60);
    if (m < 60) return `${m}m`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h}h ${m % 60}m`;
    const d = Math.floor(h / 24);
    return `${d}d ${h % 24}h`;
  }

  function formatTime(ns) {
    if (!ns) return "—";
    const d = new Date(ns / 1e6);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.add("show");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      els.toast.classList.remove("show");
    }, 2200);
  }

  function setError(msg) {
    if (!msg) {
      els.errorBanner.textContent = "";
      els.errorBanner.classList.add("hidden");
      return;
    }
    els.errorBanner.textContent = msg;
    els.errorBanner.classList.remove("hidden");
  }

  function setSseState(kind, label) {
    els.sseBadge.className = `badge badge-${kind}`;
    els.sseLabel.textContent = label;
  }

  function splitPath(p) {
    const idx = p.lastIndexOf("/");
    if (idx === -1) return { dir: "", name: p };
    return { dir: p.slice(0, idx), name: p.slice(idx + 1) };
  }

  function encodePathSegments(p) {
    return p.split("/").map(encodeURIComponent).join("/");
  }

  function updateFolderOptions() {
    const prev = els.folderFilter.value;
    const dirs = new Set();
    for (const f of state.files) {
      const { dir } = splitPath(f.path);
      if (dir) dirs.add(dir);
    }
    const sorted = Array.from(dirs).sort((a, b) => a.localeCompare(b));
    els.folderFilter.innerHTML = "";
    const allOpt = document.createElement("option");
    allOpt.value = "";
    allOpt.textContent = "All folders";
    els.folderFilter.appendChild(allOpt);
    for (const d of sorted) {
      const opt = document.createElement("option");
      opt.value = d;
      opt.textContent = d;
      els.folderFilter.appendChild(opt);
    }
    if (dirs.has(prev)) els.folderFilter.value = prev;
  }

  function renderTable() {
    const query = els.searchInput.value.trim().toLowerCase();
    const folder = els.folderFilter.value;
    const sort = els.sortSelect.value;

    let items = state.files.filter((f) => {
      if (folder) {
        const { dir } = splitPath(f.path);
        if (dir !== folder && !dir.startsWith(folder + "/")) return false;
      }
      if (query && !f.path.toLowerCase().includes(query)) return false;
      return true;
    });

    items.sort((a, b) => {
      switch (sort) {
        case "path-desc":
          return b.path.localeCompare(a.path);
        case "size-desc":
          return (b.size || 0) - (a.size || 0);
        case "size-asc":
          return (a.size || 0) - (b.size || 0);
        case "mtime-desc":
          return (b.mtime || 0) - (a.mtime || 0);
        case "mtime-asc":
          return (a.mtime || 0) - (b.mtime || 0);
        default:
          return a.path.localeCompare(b.path);
      }
    });

    els.tbody.innerHTML = "";
    if (items.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent =
        state.files.length === 0
          ? "No files are currently being served."
          : "No files match your filter.";
      tr.appendChild(td);
      els.tbody.appendChild(tr);
    } else {
      const frag = document.createDocumentFragment();
      for (const f of items) {
        const { dir, name } = splitPath(f.path);
        const tr = document.createElement("tr");

        const tdFile = document.createElement("td");
        const cell = document.createElement("div");
        cell.className = "file-cell";
        const nameEl = document.createElement("span");
        nameEl.className = "file-name";
        nameEl.textContent = name;
        cell.appendChild(nameEl);
        if (dir) {
          const dirEl = document.createElement("span");
          dirEl.className = "file-dir";
          dirEl.textContent = dir;
          cell.appendChild(dirEl);
        }
        tdFile.appendChild(cell);

        const tdSize = document.createElement("td");
        tdSize.className = "col-num";
        tdSize.textContent = formatBytes(f.size);

        const tdMtime = document.createElement("td");
        tdMtime.className = "col-mtime";
        tdMtime.textContent = formatTime(f.mtime);

        const tdHash = document.createElement("td");
        tdHash.className = "col-hash";
        if (f.sha256) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "hash-pill";
          btn.title = `Copy SHA-256: ${f.sha256}`;
          btn.textContent = `${f.sha256.slice(0, 12)}…`;
          btn.addEventListener("click", async () => {
            try {
              await navigator.clipboard.writeText(f.sha256);
              showToast("SHA-256 copied to clipboard");
            } catch {
              showToast(f.sha256);
            }
          });
          tdHash.appendChild(btn);
        } else {
          const span = document.createElement("span");
          span.className = "hash-pending";
          span.textContent = "Hashing…";
          tdHash.appendChild(span);
        }

        const tdAct = document.createElement("td");
        tdAct.className = "col-action";
        const link = document.createElement("a");
        link.className = "dl-link";
        link.href = `/files/${encodePathSegments(f.path)}`;
        link.download = name;
        link.textContent = "Download";
        tdAct.appendChild(link);

        tr.append(tdFile, tdSize, tdMtime, tdHash, tdAct);
        frag.appendChild(tr);
      }
      els.tbody.appendChild(frag);
    }

    els.showingLabel.textContent = `Showing ${items.length} of ${state.files.length} file(s)`;
  }

  async function fetchStatus() {
    try {
      const res = await fetch("/api/status", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      els.statClients.textContent = String(data.pushClients ?? 0);
      els.statUptime.textContent = formatDuration(data.uptimeSeconds ?? 0);
      if (typeof data.pendingHashes === "number") {
        els.statPending.textContent = String(data.pendingHashes);
      }
    } catch {
      // Ignore transient status poll errors
    }
  }

  async function fetchManifest(force = false) {
    try {
      const headers = {};
      if (!force && state.lastEtag) headers["If-None-Match"] = state.lastEtag;
      const res = await fetch("/manifest.json", { headers, cache: "no-store" });
      if (res.status === 304) {
        setError("");
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const etag = res.headers.get("ETag");
      if (etag) state.lastEtag = etag;
      const data = await res.json();
      state.files = Array.isArray(data) ? data : [];

      let totalSize = 0;
      let pending = 0;
      for (const f of state.files) {
        totalSize += f.size || 0;
        if (!f.sha256) pending++;
      }

      els.statFiles.textContent = String(state.files.length);
      els.statSize.textContent = formatBytes(totalSize);
      els.statPending.textContent = String(pending);
      els.lastUpdated.textContent = `Updated ${new Date().toLocaleTimeString()}`;
      setError("");
      updateFolderOptions();
      renderTable();
    } catch (err) {
      setError(`Failed to load manifest: ${err.message}`);
    }
  }

  function connectSSE() {
    if (!window.EventSource) {
      setSseState("error", "No SSE");
      return;
    }
    const es = new EventSource("/events");
    es.onopen = () => setSseState("live", "Live");
    es.addEventListener("update", () => {
      fetchManifest(true);
      fetchStatus();
    });
    es.onerror = () => {
      setSseState("connecting", "Reconnecting");
    };
  }

  function init() {
    initTheme();
    els.searchInput.addEventListener("input", renderTable);
    els.folderFilter.addEventListener("change", renderTable);
    els.sortSelect.addEventListener("change", renderTable);
    els.refreshBtn.addEventListener("click", () => {
      fetchManifest(true);
      fetchStatus();
      showToast("Manifest refreshed");
    });

    fetchManifest(true);
    fetchStatus();
    connectSSE();
    setInterval(fetchStatus, 10000);
  }

  init();
})();
