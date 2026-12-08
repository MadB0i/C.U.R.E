/* ==========================================================================
   C.U.R.E — AI Agent & Bot Scanner (Page 2: #view-agents)
   --------------------------------------------------------------------------
   Product principles:
   - Local only. Zero network telemetry. Never executes tools or MCP servers.
   - Never reads conversation/chat history contents.
   - Secret values are never stored or shown ("found, masked" only).
   - No auto-scan on load/tab switch: scanning runs only on explicit operator click.
   - Evidence badge on every row + honest INCOMPLETE reporting.
   ========================================================================== */
(function () {
  "use strict";

  function invoke(cmd, args) {
    if (window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === "function") {
      return window.__TAURI__.core.invoke(cmd, args);
    }
    if (typeof window.__TAURI_INVOKE__ === "function") {
      return window.__TAURI_INVOKE__(cmd, args);
    }
    return Promise.reject(new Error("Tauri invoke unavailable for " + cmd));
  }

  function $(id) {
    return document.getElementById(id);
  }

  function sanitizeDisplayPath(p) {
    if (!p) return "path unavailable";
    return String(p)
      .replace(/([A-Za-z]:\\Users\\)[^\\]+/gi, "$1<user>")
      .replace(/(\/home\/)[^\/]+/gi, "$1<user>")
      .replace(/(\/Users\/)[^\/]+/gi, "$1<user>");
  }

  function formatUnixTime(sec) {
    if (!sec) return "Unknown";
    try {
      return new Date(Number(sec) * 1000).toLocaleString();
    } catch (_) {
      return String(sec);
    }
  }

  function evidenceLevelOf(ev) {
    if (!ev) return "Observed";
    if (typeof ev === "string") return "Observed";
    return ev.level || "Observed";
  }

  function createEvidencePill(ev) {
    const level = evidenceLevelOf(ev);
    const pill = document.createElement("span");
    pill.className = "ar-evidence-badge level-" + level.toLowerCase();
    pill.textContent = level.toUpperCase();
    if (ev && ev.detail) pill.title = ev.detail;
    return pill;
  }

  function makeRevealBtn(targetPath, labelText) {
    const btn = document.createElement("button");
    btn.className = "ar-btn-reveal";
    btn.type = "button";
    btn.textContent = labelText || "Reveal";
    btn.addEventListener("click", async function (e) {
      e.stopPropagation();
      try {
        await invoke("storage_reveal", { path: targetPath });
      } catch (err) {
        if (els.ticker) els.ticker.textContent = "Could not reveal path: " + err;
      }
    });
    return btn;
  }

  let els = {};
  let lastGroups = null;
  let lastInventory = null;
  let isScanning = false;
  let selectedWorkspace = "";

  function cacheEls() {
    els = {
      catComp: $("ar-cat-companion"),
      scanBtn: $("ar-scan-now"),
      scanBtnText: $("ar-scan-btn-text"),
      pickWsBtn: $("ar-pick-ws-btn"),
      wsChip: $("ar-ws-chip"),
      wsText: $("ar-ws-text"),
      wsClear: $("ar-ws-clear"),
      progressBar: $("ar-progress-bar"),
      ticker: $("ar-phase-ticker"),
      lastChecked: $("ar-last-checked"),
      kpiAgents: $("ar-kpi-agents-count"),
      kpiProcsMem: $("ar-kpi-procs-memory"),
      kpiUnverified: $("ar-kpi-unverified-count"),
      kpiTrustCard: $("ar-kpi-unverified-card"),
      coverageStrip: $("ar-coverage-strip"),
      coverageBadge: $("ar-coverage-badge"),
      coverageSummary: $("ar-coverage-summary"),
      coverageMeta: $("ar-coverage-meta"),
      coverageChips: $("ar-coverage-chips"),
      idleCard: $("ar-idle-card"),
      cleanCard: $("ar-clean-card"),
      cleanTitle: $("ar-clean-title"),
      cleanSub: $("ar-clean-sub"),
      agentsCard: $("ar-agents-card"),
      groupedList: $("ar-grouped-list"),
      inventoryPanels: $("ar-inventory-panels"),
      mcpBadge: $("ar-mcp-badge"),
      mcpList: $("ar-mcp-list"),
      secretsBadge: $("ar-secrets-badge"),
      secretsList: $("ar-secrets-list"),
      installedBadge: $("ar-installed-badge"),
      installedList: $("ar-installed-list"),
      extPersistBadge: $("ar-ext-persist-badge"),
      extPersistList: $("ar-ext-persist-list"),
      incompleteCard: $("ar-incomplete-card"),
      incompleteBadge: $("ar-incomplete-badge"),
      incompleteList: $("ar-incomplete-list"),
    };
  }

  let cleanResetTimer = null;
  function renderSonarBlips(groups) {
    const host = $("ar-sonar-blips");
    if (!host) return;
    while (host.firstChild) host.removeChild(host.firstChild);
    if (!Array.isArray(groups) || groups.length === 0) return;

    const ns = "http://www.w3.org/2000/svg";
    const cx = 190;
    const cy = 90;
    const list = groups.slice(0, 6);
    list.forEach((g, idx) => {
      const angle = (-Math.PI / 3) + (idx * (2 * Math.PI)) / Math.max(list.length, 3);
      const radius = 58 + (idx % 2) * 10;
      const bx = Math.round(cx + Math.cos(angle) * radius);
      const by = Math.round(cy + Math.sin(angle) * radius);

      const tone =
        g.trust === "suspicious"
          ? "#f43f5e"
          : g.trust === "verified"
          ? "#38bdf8"
          : "#f59e0b";

      const grp = document.createElementNS(ns, "g");
      grp.setAttribute("class", "ar-blip-node");
      grp.style.setProperty("--blip-delay", (idx * 160) + "ms");

      const ring = document.createElementNS(ns, "circle");
      ring.setAttribute("class", "ar-blip-ping");
      ring.setAttribute("cx", String(bx));
      ring.setAttribute("cy", String(by));
      ring.setAttribute("r", "7");
      ring.setAttribute("stroke", tone);
      ring.setAttribute("stroke-width", "1.2");
      ring.setAttribute("fill", "none");

      const core = document.createElementNS(ns, "circle");
      core.setAttribute("class", "ar-blip-core");
      core.setAttribute("cx", String(bx));
      core.setAttribute("cy", String(by));
      core.setAttribute("r", "3.2");
      core.setAttribute("fill", tone);

      const title = document.createElementNS(ns, "title");
      title.textContent = `${g.name}: ${g.pids.length} proc(s), ${g.totalRamMb} MB`;

      grp.append(ring, core, title);
      host.appendChild(grp);
    });
  }

  function setOculusState(state, customLabel, customSub) {
    if (cleanResetTimer) {
      clearTimeout(cleanResetTimer);
      cleanResetTimer = null;
    }
    const oculus = $("ar-oculus-core");
    const badgeText = $("ar-sensor-label");
    const subText = $("ar-sub-status");
    if (!oculus) return;
    oculus.classList.remove("is-scanning", "is-clean", "is-locked", "is-idle");
    if (state === "scanning") {
      oculus.classList.add("is-scanning");
      if (badgeText) badgeText.textContent = customLabel || "AI RADAR: SCANNING MEMORY & CONFIGS";
      if (subText) subText.textContent = customSub || "READ-ONLY AGENT AUDIT";
    } else if (state === "clean") {
      oculus.classList.add("is-clean");
      if (badgeText) badgeText.textContent = customLabel || "AI RADAR: ZERO AGENTS (CLEAN)";
      if (subText) subText.textContent = customSub || "ALL SYSTEMS AUDITED";
      cleanResetTimer = setTimeout(() => {
        if (!isScanning && (!lastGroups || lastGroups.length === 0)) {
          setOculusState("idle");
        }
      }, 5000);
    } else if (state === "threat-found" || state === "locked") {
      oculus.classList.add("is-locked");
      if (badgeText) badgeText.textContent = customLabel || "TARGET LOCKED: AGENT DETECTED";
      if (subText) subText.textContent = customSub || "ACTIVE PROCESSES / EXPOSURE AUDIT";
    } else {
      oculus.classList.add("is-idle");
      if (badgeText) badgeText.textContent = customLabel || "AI RADAR: STANDBY";
      if (subText) subText.textContent = customSub || "AUTHENTICODE VERIFIED";
    }
  }

  function setProgress(pct, message) {
    if (els.progressBar) {
      els.progressBar.style.width = pct + "%";
    }
    if (els.ticker && message) {
      els.ticker.textContent = message;
    }
  }

  function updateWsChip() {
    if (!els.wsChip || !els.wsText) return;
    if (selectedWorkspace) {
      els.wsText.textContent = sanitizeDisplayPath(selectedWorkspace);
      els.wsText.title = selectedWorkspace;
      els.wsChip.classList.remove("hidden");
    } else {
      els.wsText.textContent = "";
      els.wsChip.classList.add("hidden");
    }
  }

  async function pickWorkspaceFolder() {
    try {
      const picked = await invoke("pick_scan_folder", {
        initialDir: selectedWorkspace || null,
      });
      if (picked && String(picked).trim()) {
        selectedWorkspace = String(picked).trim();
        updateWsChip();
        if (els.ticker) {
          els.ticker.textContent = `Workspace selected for .env / .mcp.json check: ${sanitizeDisplayPath(selectedWorkspace)}. Click "Scan Active Agents".`;
        }
      }
    } catch (err) {
      if (els.ticker) els.ticker.textContent = "Workspace picker cancelled: " + err;
    }
  }

  async function fetchRadarData() {
    return await invoke("agent_radar", {
      workspaceFolder: selectedWorkspace || null,
    });
  }

  function groupProcesses(data) {
    const groups = [];
    const supported = data && data.supported_agents ? data.supported_agents : [];

    for (const panel of supported) {
      const procs = panel.processes || [];
      if (!panel.detected && procs.length === 0) continue;
      if (procs.length === 0) continue;

      let totalBytes = 0;
      const pids = [];
      let minPid = Infinity;
      let primaryExe = "";
      let hasMismatch = false;
      let allVerified = true;

      for (const p of procs) {
        pids.push(p.pid);
        if (p.pid < minPid) minPid = p.pid;
        if (!primaryExe && p.exe_path) primaryExe = p.exe_path;
        if (p.memory_usage_bytes) totalBytes += p.memory_usage_bytes;

        const ident = (p.identity || "").toLowerCase();
        if (ident === "suspectmismatch" || ident === "suspect_mismatch") {
          hasMismatch = true;
        }
        if (ident !== "verified") {
          allVerified = false;
        }
      }

      let trust = "unverified";
      let trustLabel = "UNSIGNED / LOCAL";
      if (hasMismatch) {
        trust = "suspicious";
        trustLabel = "SUSPECT MISMATCH";
      } else if (allVerified) {
        trust = "verified";
        trustLabel = "VERIFIED SIGNED";
      }

      groups.push({
        id: panel.id || panel.label.toLowerCase(),
        name: panel.label,
        isModelServer: !!panel.is_model_server,
        primaryPid: minPid === Infinity ? (pids[0] || 0) : minPid,
        pids: pids,
        primaryExePath: primaryExe || (panel.label + ".exe"),
        totalRamMb: Math.round(totalBytes / (1024 * 1024)),
        processes: procs,
        trust: trust,
        trustLabel: trustLabel,
      });
    }

    return groups;
  }

  function renderGroupedCards(groups) {
    if (!els.groupedList) return;
    els.groupedList.replaceChildren();
    const maxRam = Math.max(1, ...groups.map((itemGroup) => itemGroup.totalRamMb || 0));

    for (let idx = 0; idx < groups.length; idx++) {
      const g = groups[idx];
      const ramScale = Math.max(0.06, Math.min(1, (g.totalRamMb || 0) / maxRam));

      const item = document.createElement("div");
      item.className = "ar-grouped-item";
      item.dataset.agentId = g.id;
      item.style.setProperty("--stagger-idx", String(Math.min(idx, 10)));

      const left = document.createElement("div");
      left.className = "ar-item-left";

      const nameline = document.createElement("div");
      nameline.className = "ar-item-nameline";

      const nameSpan = document.createElement("span");
      nameSpan.className = "ar-agent-name";
      nameSpan.textContent = g.name;

      const typeBadge = document.createElement("span");
      typeBadge.className = "ar-badge-type " + (g.isModelServer ? "ar-type-server" : "ar-type-agent");
      typeBadge.textContent = g.isModelServer ? "MODEL SERVER" : "AI AGENT";

      const trustBadge = document.createElement("span");
      let trustCls = "ar-trust-unverified";
      if (g.trust === "verified") trustCls = "ar-trust-verified";
      if (g.trust === "suspicious") trustCls = "ar-trust-suspicious";
      trustBadge.className = "ar-badge-trust " + trustCls;
      trustBadge.textContent = g.trustLabel;

      const evPill = createEvidencePill({
        level: "Observed",
        detail: `Observed ${g.pids.length} running process(es) with executable identity '${g.trustLabel}'`,
      });

      nameline.append(nameSpan, typeBadge, trustBadge, evPill);

      const specs = document.createElement("div");
      specs.className = "ar-item-specs";
      const s1 = document.createElement("span");
      s1.className = "ar-spec-pill";
      s1.textContent = `Primary PID: ${g.primaryPid}`;
      const s2 = document.createElement("span");
      s2.className = "ar-spec-pill";
      s2.textContent = `${g.pids.length} process${g.pids.length === 1 ? "" : "es"}`;
      const s3 = document.createElement("span");
      s3.className = "ar-spec-pill ar-ram-pill";
      s3.textContent = `${g.totalRamMb} MB RAM`;

      const toggleBtn = document.createElement("button");
      toggleBtn.className = "ar-pids-toggle-btn";
      toggleBtn.type = "button";
      toggleBtn.setAttribute("aria-expanded", "false");
      toggleBtn.textContent = `PIDs (${g.pids.length}) ▾`;

      specs.append(s1, s2, s3, toggleBtn);

      const ramTrack = document.createElement("div");
      ramTrack.className = "ar-ram-bar-track";
      ramTrack.setAttribute("aria-hidden", "true");
      const ramFill = document.createElement("div");
      ramFill.className = "ar-ram-bar-fill";
      ramFill.style.setProperty("--ram-scale", ramScale.toFixed(3));
      ramTrack.appendChild(ramFill);

      const pathEl = document.createElement("div");
      pathEl.className = "ar-item-path";
      pathEl.textContent = sanitizeDisplayPath(g.primaryExePath);
      pathEl.title = g.primaryExePath;

      const drawer = document.createElement("div");
      drawer.className = "ar-pids-drawer hidden";
      if (Array.isArray(g.processes)) {
        g.processes.forEach((proc) => {
          const row = document.createElement("div");
          row.className = "ar-pid-subrow";
          const mb = Math.round((proc.memory_usage_bytes || 0) / (1024 * 1024));
          const pidLabel = document.createElement("span");
          pidLabel.className = "ar-pid-num";
          pidLabel.textContent = `PID ${proc.pid}`;
          const nmLabel = document.createElement("span");
          nmLabel.className = "ar-pid-name";
          nmLabel.textContent = proc.name || g.name;
          const memLabel = document.createElement("span");
          memLabel.className = "ar-pid-mem";
          memLabel.textContent = `${mb} MB`;
          const idLabel = document.createElement("span");
          idLabel.className = "ar-pid-id";
          idLabel.textContent = proc.identity || "Unknown";
          row.append(pidLabel, nmLabel, memLabel, idLabel);
          drawer.appendChild(row);
        });
      }
      toggleBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const willOpen = drawer.classList.contains("hidden");
        drawer.classList.toggle("hidden", !willOpen);
        drawer.classList.toggle("is-open", willOpen);
        toggleBtn.setAttribute("aria-expanded", willOpen ? "true" : "false");
        toggleBtn.textContent = willOpen
          ? `PIDs (${g.pids.length}) ▴`
          : `PIDs (${g.pids.length}) ▾`;
      });

      left.append(nameline, specs, ramTrack, pathEl, drawer);

      const actions = document.createElement("div");
      actions.className = "ar-item-actions";

      const revealBtn = makeRevealBtn(g.primaryExePath, "Open Folder");
      const stopBtn = document.createElement("button");
      stopBtn.className = "ar-btn-stop";
      stopBtn.type = "button";
      stopBtn.title = "Safely terminate all child processes for this agent";
      stopBtn.textContent = "Stop Agent";
      stopBtn.addEventListener("click", async function (e) {
        e.stopPropagation();
        const ok = window.confirm(
          `Stop ${g.name} (${g.pids.length} process${g.pids.length === 1 ? "" : "es"}: ${g.pids.join(", ")})?\n\n` +
          `C.U.R.E will attempt a graceful close first and verify process exit.`
        );
        if (!ok) return;
        stopBtn.disabled = true;
        stopBtn.textContent = "Stopping...";
        item.classList.add("ar-item-swatting");
        setOculusState("scanning", "TERMINATING AGENT PROCESSES…", `PIDS: ${g.pids.join(", ")}`);
        try {
          await invoke("stop_agent_pids", {
            pids: g.pids,
            confirmed: true,
            confirmationTokens: g.pids.map((p) => "END_" + p),
          });
          setTimeout(scanAgents, 650);
        } catch (err) {
          item.classList.remove("ar-item-swatting");
          stopBtn.disabled = false;
          stopBtn.textContent = "Stop Agent";
          if (els.ticker) els.ticker.textContent = "Could not stop agent: " + err;
          setOculusState("locked", "TERMINATION REFUSED", "PROCESS LOCKED BY OS");
        }
      });

      actions.append(revealBtn, stopBtn);
      item.append(left, actions);
      els.groupedList.appendChild(item);
    }
  }

  function renderCoverageStrip(inv) {
    if (!els.coverageStrip) return;
    if (!inv || !Array.isArray(inv.coverage)) {
      els.coverageStrip.classList.add("hidden");
      return;
    }

    els.coverageStrip.classList.remove("hidden");
    const rows = inv.coverage;
    const incompleteRows = rows.filter((r) => r && r.state !== "Checked");
    const hasIncomplete = incompleteRows.length > 0 || (inv.incomplete_items && inv.incomplete_items.length > 0);
    const checkedCount = rows.length - incompleteRows.length;

    if (els.coverageBadge) {
      els.coverageBadge.classList.remove("is-complete", "is-incomplete");
      if (hasIncomplete) {
        els.coverageBadge.textContent = `INCOMPLETE (${checkedCount}/${rows.length} CHECKED)`;
        els.coverageBadge.classList.add("is-incomplete");
      } else {
        els.coverageBadge.textContent = `COVERAGE COMPLETE (${checkedCount}/${rows.length})`;
        els.coverageBadge.classList.add("is-complete");
      }
    }

    if (els.coverageSummary) {
      els.coverageSummary.textContent = hasIncomplete
        ? "Some agent audit areas are partial or skipped (see INCOMPLETE panel below)."
        : "All local agent folders, MCP configs, secret checks, extensions & persistence layers checked.";
    }

    if (els.coverageMeta) {
      els.coverageMeta.textContent = [
        `${(inv.installed_folders || []).length} installed`,
        `${(inv.mcp_servers || []).length} MCP`,
        `${(inv.secret_exposures || []).length} masked secrets`,
        `${(inv.editor_extensions || []).length} extensions`,
        `${(inv.persistence_hooks || []).length} persistence`,
      ].join(" · ");
    }

    if (els.coverageChips) {
      els.coverageChips.replaceChildren();
      for (const row of rows) {
        const isOk = row.state === "Checked";
        const chip = document.createElement("span");
        chip.className = "vr-cov-chip " + (isOk ? "is-ok" : "is-warn");
        chip.textContent = `${row.area}: ${row.detail}`;
        chip.title = row.detail;
        els.coverageChips.appendChild(chip);
      }
    }
  }

  function appendEmptyMessage(container, msg) {
    const div = document.createElement("div");
    div.className = "ar-empty-subrow";
    div.textContent = msg;
    container.appendChild(div);
  }

  function renderInventoryPanels(inv) {
    if (!els.inventoryPanels) return;
    if (!inv) {
      els.inventoryPanels.classList.add("hidden");
      return;
    }

    els.inventoryPanels.classList.remove("hidden");
    const mcpServers = inv.mcp_servers || [];
    const secrets = inv.secret_exposures || [];
    const installed = inv.installed_folders || [];
    const extensions = inv.editor_extensions || [];
    const persistence = inv.persistence_hooks || [];
    const incomplete = inv.incomplete_items || [];

    // 1. MCP Servers
    if (els.mcpBadge) els.mcpBadge.textContent = `${mcpServers.length} server${mcpServers.length === 1 ? "" : "s"}`;
    if (els.mcpList) {
      els.mcpList.replaceChildren();
      if (mcpServers.length === 0) {
        appendEmptyMessage(els.mcpList, "No MCP server definitions found in standard client configs or selected workspace.");
      } else {
        for (const s of mcpServers) {
          const card = document.createElement("div");
          card.className = "ar-grouped-item ar-inv-item";

          const left = document.createElement("div");
          left.className = "ar-item-left";

          const top = document.createElement("div");
          top.className = "ar-item-nameline";

          const nm = document.createElement("span");
          nm.className = "ar-agent-name";
          nm.textContent = s.name;

          const tr = document.createElement("span");
          tr.className = "ar-badge-type ar-type-server";
          tr.textContent = (s.transport || "unknown").toUpperCase();

          top.append(nm, tr, createEvidencePill(s.evidence));

          const cmdEl = document.createElement("div");
          cmdEl.className = "ar-item-path";
          const argStr = Array.isArray(s.args) && s.args.length ? " " + s.args.join(" ") : "";
          cmdEl.textContent = `${s.command || "(no command)"}${argStr}`;

          const srcEl = document.createElement("div");
          srcEl.className = "ar-meta-subline";
          srcEl.textContent = "Source: " + sanitizeDisplayPath(s.source_file);
          srcEl.title = s.source_file;

          const factsRow = document.createElement("div");
          factsRow.className = "ar-chips-row";
          for (const fact of s.observed_facts || []) {
            const fc = document.createElement("span");
            fc.className = "ar-fact-chip";
            fc.textContent = fact;
            factsRow.appendChild(fc);
          }
          for (const envKey of s.env_var_names || []) {
            const ec = document.createElement("span");
            ec.className = "ar-env-chip";
            ec.textContent = "ENV: " + envKey;
            factsRow.appendChild(ec);
          }

          left.append(top, cmdEl, srcEl, factsRow);
          const actions = document.createElement("div");
          actions.className = "ar-item-actions";
          actions.appendChild(makeRevealBtn(s.source_file, "Reveal Config"));

          card.append(left, actions);
          els.mcpList.appendChild(card);
        }
      }
    }

    // 2. Masked Secret Exposure Audit
    if (els.secretsBadge) els.secretsBadge.textContent = `${secrets.length} found (masked)`;
    if (els.secretsList) {
      els.secretsList.replaceChildren();
      if (secrets.length === 0) {
        appendEmptyMessage(els.secretsList, "No key-like secret values detected in audited agent configs or workspace .env files.");
      } else {
        for (const sec of secrets) {
          const card = document.createElement("div");
          card.className = "ar-grouped-item ar-inv-item ar-sec-item";

          const left = document.createElement("div");
          left.className = "ar-item-left";

          const top = document.createElement("div");
          top.className = "ar-item-nameline";

          const kt = document.createElement("span");
          kt.className = "ar-agent-name";
          kt.textContent = sec.key_type;

          const st = document.createElement("span");
          st.className = "ar-secret-masked-pill";
          st.textContent = (sec.status || "found, masked").toUpperCase();

          top.append(kt, st, createEvidencePill(sec.evidence));

          if (sec.variable_name) {
            const vp = document.createElement("span");
            vp.className = "ar-env-chip";
            vp.textContent = "Key: " + sec.variable_name;
            top.appendChild(vp);
          }

          const pathEl = document.createElement("div");
          pathEl.className = "ar-item-path";
          const lineSuffix = sec.line_number ? ` (line ${sec.line_number})` : "";
          pathEl.textContent = sanitizeDisplayPath(sec.file_path) + lineSuffix;
          pathEl.title = sec.file_path;

          left.append(top, pathEl);
          const actions = document.createElement("div");
          actions.className = "ar-item-actions";
          actions.appendChild(makeRevealBtn(sec.file_path, "Reveal File"));

          card.append(left, actions);
          els.secretsList.appendChild(card);
        }
      }
    }

    // 3. Installed Agent Folders
    if (els.installedBadge) els.installedBadge.textContent = `${installed.length} folder${installed.length === 1 ? "" : "s"}`;
    if (els.installedList) {
      els.installedList.replaceChildren();
      if (installed.length === 0) {
        appendEmptyMessage(els.installedList, "No documented AI agent home/config folders found in this user profile.");
      } else {
        for (const f of installed) {
          const card = document.createElement("div");
          card.className = "ar-grouped-item ar-inv-item";

          const left = document.createElement("div");
          left.className = "ar-item-left";

          const top = document.createElement("div");
          top.className = "ar-item-nameline";

          const lbl = document.createElement("span");
          lbl.className = "ar-agent-name";
          lbl.textContent = f.label;

          const sc = document.createElement("span");
          sc.className = "ar-spec-pill";
          sc.textContent = f.size_class;

          top.append(lbl, sc, createEvidencePill(f.evidence));

          const specs = document.createElement("div");
          specs.className = "ar-meta-subline";
          specs.textContent = `${f.entry_count} entries · Last modified: ${formatUnixTime(f.last_modified_unix)} · Conversation history never read`;

          const pathEl = document.createElement("div");
          pathEl.className = "ar-item-path";
          pathEl.textContent = sanitizeDisplayPath(f.path);
          pathEl.title = f.path;

          left.append(top, specs, pathEl);
          const actions = document.createElement("div");
          actions.className = "ar-item-actions";
          actions.appendChild(makeRevealBtn(f.path, "Open Folder"));

          card.append(left, actions);
          els.installedList.appendChild(card);
        }
      }
    }

    // 4. Editor AI Extensions & Agent Persistence
    const extPersistTotal = extensions.length + persistence.length;
    if (els.extPersistBadge) els.extPersistBadge.textContent = `${extPersistTotal} item${extPersistTotal === 1 ? "" : "s"}`;
    if (els.extPersistList) {
      els.extPersistList.replaceChildren();
      if (extPersistTotal === 0) {
        appendEmptyMessage(els.extPersistList, "No AI coding editor extensions or agent startup persistence hooks detected.");
      } else {
        for (const ext of extensions) {
          const card = document.createElement("div");
          card.className = "ar-grouped-item ar-inv-item";

          const left = document.createElement("div");
          left.className = "ar-item-left";

          const top = document.createElement("div");
          top.className = "ar-item-nameline";

          const ed = document.createElement("span");
          ed.className = "ar-badge-type ar-type-agent";
          ed.textContent = (ext.editor || "EDITOR").toUpperCase();

          const dn = document.createElement("span");
          dn.className = "ar-agent-name";
          dn.textContent = `${ext.display_name} (${ext.extension_id} v${ext.version})`;

          top.append(dn, ed, createEvidencePill(ext.evidence));

          const pathEl = document.createElement("div");
          pathEl.className = "ar-item-path";
          pathEl.textContent = sanitizeDisplayPath(ext.manifest_path);
          pathEl.title = ext.manifest_path;

          left.append(top, pathEl);
          const actions = document.createElement("div");
          actions.className = "ar-item-actions";
          actions.appendChild(makeRevealBtn(ext.manifest_path, "Reveal Manifest"));

          card.append(left, actions);
          els.extPersistList.appendChild(card);
        }

        for (const hook of persistence) {
          const card = document.createElement("div");
          card.className = "ar-grouped-item ar-inv-item";

          const left = document.createElement("div");
          left.className = "ar-item-left";

          const top = document.createElement("div");
          top.className = "ar-item-nameline";

          const nm = document.createElement("span");
          nm.className = "ar-agent-name";
          nm.textContent = hook.name;

          const src = document.createElement("span");
          src.className = "ar-badge-type ar-type-server";
          src.textContent = `${hook.source} · ${hook.matched_agent}`;

          top.append(nm, src, createEvidencePill(hook.evidence));

          const cmdEl = document.createElement("div");
          cmdEl.className = "ar-item-path";
          cmdEl.textContent = sanitizeDisplayPath(hook.command || hook.location);
          cmdEl.title = hook.command || hook.location || "";

          left.append(top, cmdEl);
          if (hook.location && hook.location !== hook.command) {
            const locEl = document.createElement("div");
            locEl.className = "ar-meta-subline";
            locEl.textContent = "Location: " + sanitizeDisplayPath(hook.location);
            locEl.title = hook.location;
            left.appendChild(locEl);
          }

          if (hook.location && /^[A-Za-z]:[\\/]/.test(hook.location)) {
            const actions = document.createElement("div");
            actions.className = "ar-item-actions";
            actions.appendChild(makeRevealBtn(hook.location, "Reveal Entry"));
            card.append(left, actions);
          } else {
            card.append(left);
          }
          els.extPersistList.appendChild(card);
        }
      }
    }

    // 5. INCOMPLETE section
    if (els.incompleteCard && els.incompleteList && els.incompleteBadge) {
      els.incompleteList.replaceChildren();
      if (incomplete.length === 0) {
        els.incompleteCard.classList.add("hidden");
      } else {
        els.incompleteCard.classList.remove("hidden");
        els.incompleteBadge.textContent = `${incomplete.length} item${incomplete.length === 1 ? "" : "s"}`;
        for (const inc of incomplete) {
          const row = document.createElement("div");
          row.className = "ar-incomplete-row";

          const left = document.createElement("div");
          left.className = "ar-item-left";

          const top = document.createElement("div");
          top.className = "ar-item-nameline";
          const areaBadge = document.createElement("span");
          areaBadge.className = "vr-manual-pill";
          areaBadge.textContent = inc.area;
          const evUnknown = createEvidencePill({ level: "Unknown", detail: inc.reason });
          top.append(areaBadge, evUnknown);

          const pEl = document.createElement("div");
          pEl.className = "ar-item-path";
          pEl.textContent = sanitizeDisplayPath(inc.path);
          pEl.title = inc.path;

          const rEl = document.createElement("div");
          rEl.className = "ar-meta-subline";
          rEl.textContent = inc.reason;

          left.append(top, pEl, rEl);
          row.appendChild(left);
          els.incompleteList.appendChild(row);
        }
      }
    }
  }

  function updateKpis(groups, inv) {
    const totalAgents = groups.length;
    let totalProcs = 0;
    let totalRam = 0;
    let unverifiedCount = 0;

    for (const g of groups) {
      totalProcs += g.pids.length;
      totalRam += g.totalRamMb;
      if (g.trust !== "verified") {
        unverifiedCount++;
      }
    }

    const secretCount = inv && Array.isArray(inv.secret_exposures) ? inv.secret_exposures.length : 0;

    if (els.kpiAgents) els.kpiAgents.textContent = totalAgents;
    if (els.kpiProcsMem) els.kpiProcsMem.textContent = totalProcs + " procs · " + totalRam + " MB";
    if (els.kpiUnverified) els.kpiUnverified.textContent = unverifiedCount;

    if (els.kpiTrustCard) {
      els.kpiTrustCard.classList.toggle("has-unverified", unverifiedCount > 0 || secretCount > 0);
    }
  }

  async function scanAgents() {
    if (isScanning) return;
    isScanning = true;
    cacheEls();
    setOculusState("idle");

    if (els.scanBtn) els.scanBtn.disabled = true;
    if (els.scanBtnText) els.scanBtnText.textContent = "Scanning Agents & Configs...";

    renderSonarBlips([]);
    setOculusState("scanning");
    setProgress(25, "Enumerating running agents, installed homes & MCP configs...");
    if (els.agentsCard && els.groupedList) {
      if (els.idleCard) els.idleCard.classList.add("hidden");
      if (els.cleanCard) els.cleanCard.classList.add("hidden");
      els.agentsCard.classList.remove("hidden");
      els.groupedList.replaceChildren();
      for (let i = 0; i < 2; i++) {
        const skCard = document.createElement("div");
        skCard.className = "cure-shimmer-card";
        const skBar = document.createElement("div");
        skBar.className = "cure-shimmer-bar";
        skCard.appendChild(skBar);
        els.groupedList.appendChild(skCard);
      }
    }

    try {
      const data = await fetchRadarData();
      setProgress(75, "Auditing secret exposure masks, editor extensions & coverage...");

      const groups = groupProcesses(data);
      const inv = (data && data.inventory) || null;
      lastGroups = groups;
      lastInventory = inv;

      updateKpis(groups, inv);
      renderCoverageStrip(inv);
      renderInventoryPanels(inv);

      if (els.lastChecked) {
        const ts = (inv && inv.last_checked_unix) || (data && data.generated_unix);
        els.lastChecked.textContent = "Last checked: " + formatUnixTime(ts);
      }

      if (els.idleCard) els.idleCard.classList.add("hidden");

      const invCount = inv
        ? (inv.installed_folders || []).length +
          (inv.mcp_servers || []).length +
          (inv.secret_exposures || []).length +
          (inv.editor_extensions || []).length +
          (inv.persistence_hooks || []).length
        : 0;

      if (groups.length === 0) {
        renderSonarBlips([]);
        if (els.cleanCard) els.cleanCard.classList.remove("hidden");
        if (els.agentsCard) els.agentsCard.classList.add("hidden");
        if (els.cleanTitle) els.cleanTitle.textContent = "No Active AI Agents Running";
        if (els.cleanSub) {
          els.cleanSub.textContent = invCount > 0
            ? `Zero running agent processes in memory. See read-only config inventory below (${invCount} item(s) observed).`
            : "Zero background coding agents, local LLM servers, or automation bots detected in memory.";
        }
        setOculusState("clean", "AI RADAR: 0 ACTIVE PROCESSES", invCount > 0 ? "INVENTORY LOADED BELOW" : "NO AGENTS RUNNING");
        setProgress(100, `Scan complete — 0 running processes · ${invCount} inventory item(s) checked`);
      } else {
        if (els.cleanCard) els.cleanCard.classList.add("hidden");
        if (els.agentsCard) els.agentsCard.classList.remove("hidden");
        renderGroupedCards(groups);
        renderSonarBlips(groups);

        const unverified = groups.filter((g) => g.trust !== "verified").length;
        const totalProcs = groups.reduce((acc, g) => acc + g.pids.length, 0);
        const mcpCount = inv && inv.mcp_servers ? inv.mcp_servers.length : 0;
        const secCount = inv && inv.secret_exposures ? inv.secret_exposures.length : 0;

        const alertLabel = `TARGET LOCKED: ${groups.length} AGENT(S) ACTIVE`;
        const alertSub = secCount > 0
          ? `${secCount} MASKED SECRET(S) · ${mcpCount} MCP SERVER(S)`
          : `${totalProcs} PROCESSES · ${mcpCount} MCP SERVER(S)`;
        setOculusState("locked", alertLabel, alertSub);
        setProgress(
          100,
          `Scan complete — ${groups.length} active agent(s), ${mcpCount} MCP server(s), ${secCount} masked secret finding(s)`
        );
      }
    } catch (err) {
      renderSonarBlips([]);
      if (els.groupedList) {
        els.groupedList.textContent = "";
        const errBox = document.createElement("div");
        errBox.className = "ar-scan-error-box";
        errBox.textContent = "Agent scan failed: " + String(err);
        els.groupedList.appendChild(errBox);
      }
      setProgress(100, "Scan failed: " + err);
      setOculusState("idle");
    } finally {
      isScanning = false;
      if (els.scanBtn) els.scanBtn.disabled = false;
      if (els.scanBtnText) els.scanBtnText.textContent = "Scan Active Agents";
    }
  }

  function wire() {
    cacheEls();
    updateWsChip();

    if (els.scanBtn) {
      els.scanBtn.addEventListener("click", scanAgents);
    }
    if (els.pickWsBtn) {
      els.pickWsBtn.addEventListener("click", pickWorkspaceFolder);
    }
    if (els.wsClear) {
      els.wsClear.addEventListener("click", function () {
        selectedWorkspace = "";
        updateWsChip();
      });
    }
  }

  window.CureAgentRadar = {
    refresh: function () {
      cacheEls();
      if (lastGroups) {
        updateKpis(lastGroups, lastInventory);
      }
    },
    scan: scanAgents,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire);
  } else {
    wire();
  }
})();
