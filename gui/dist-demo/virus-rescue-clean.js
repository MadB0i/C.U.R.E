/**
 * Virus Rescue Controller (Tab 1: #scan-view)
 * Scope controls (Quick / Deep + Hidden / Custom Folder), honest coverage reporting,
 * reversible Quarantine Vault with 1-click Undo & typed-DELETE purge modal,
 * forensic details modal, and 4-stage de-obfuscation telemetry pipeline.
 */
(function () {
  "use strict";

  function invoke(cmd, args) {
    if (window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke) {
      return window.__TAURI__.core.invoke(cmd, args);
    }
    if (window.__TAURI_INVOKE__) {
      return window.__TAURI_INVOKE__(cmd, args);
    }
    return Promise.reject(new Error("Tauri invoke not available for " + cmd));
  }

  const els = {};
  let currentThreats = [];
  let isScanning = false;
  let elapsedTimer = null;
  let scanStartTime = 0;
  let liveScannedCount = 0;
  let peakEntropyVal = 0.0;
  let stageChoreographyTimers = [];
  let pendingScanSummary = null;
  let pendingScanDone = false;
  let pendingScanError = "";
  let choreographyFinished = false;
  let lastSummary = null;
  let purgeTargetId = null;
  let quarantineVaultOpen = false;

  const scanOptions = {
    mode: "quick",
    customFolder: "",
    includeHiddenDirs: true,
    scanAds: true,
  };

  function clearChoreography() {
    stageChoreographyTimers.forEach((t) => clearTimeout(t));
    stageChoreographyTimers = [];
    pendingScanSummary = null;
    pendingScanDone = false;
    pendingScanError = "";
    choreographyFinished = false;
  }

  function cacheEls() {
    els.startBtn = document.getElementById("xray-start-btn");
    els.startBtnText = document.getElementById("vr-scan-btn-text");
    els.cancelScanBtn = document.getElementById("vr-cancel-scan-btn");
    els.dropTestBtn = document.getElementById("vr-drop-test-btn");
    els.catComp = document.getElementById("vr-cat-companion");
    els.progressBar = document.getElementById("vr-progress-bar");
    els.phaseTicker = document.getElementById("vr-phase-ticker");
    els.inspectedVal = document.getElementById("xray-inspected");
    els.elapsedVal = document.getElementById("scan-elapsed");
    els.findingsVal = document.getElementById("xray-findings");
    els.kpiThreatsCard = document.getElementById("vr-kpi-threats-card");
    els.cleanCard = document.getElementById("vr-clean-card");
    els.cleanTitle = document.getElementById("vr-clean-title");
    els.cleanSub = document.getElementById("vr-clean-sub");
    els.threatsContainer = document.getElementById("vr-threats-container");
    els.threatsBadge = document.getElementById("vr-threats-badge");
    els.threatsList = document.getElementById("xr-result-findings");
    els.deleteAllBtn = document.getElementById("vr-delete-all-btn");
    els.idleCard = document.getElementById("vr-idle-card");
    els.exportSarifBtn = document.getElementById("vr-export-sarif-btn");
    els.customRulesBtn = document.getElementById("vr-custom-rules-btn");

    // Scope & option controls
    els.modeQuick = document.getElementById("vr-mode-quick");
    els.modeDeep = document.getElementById("vr-mode-deep");
    els.modeCustom = document.getElementById("vr-mode-custom");
    els.pickFolderBtn = document.getElementById("vr-pick-folder-btn");
    els.customPathChip = document.getElementById("vr-custom-path-chip");
    els.customPathText = document.getElementById("vr-custom-path-text");
    els.customPathClear = document.getElementById("vr-custom-path-clear");
    els.optHidden = document.getElementById("vr-opt-hidden");
    els.optAds = document.getElementById("vr-opt-ads");

    // Coverage strip
    els.coverageStrip = document.getElementById("vr-coverage-strip");
    els.coverageBadge = document.getElementById("vr-coverage-badge");
    els.coverageSummary = document.getElementById("vr-coverage-summary");
    els.coverageMeta = document.getElementById("vr-coverage-meta");
    els.coverageChips = document.getElementById("vr-coverage-chips");

    // Quarantine Vault
    els.quarantineToggleBtn = document.getElementById("vr-quarantine-toggle-btn");
    els.quarantineCount = document.getElementById("vr-quarantine-count");
    els.quarantinePanel = document.getElementById("vr-quarantine-panel");
    els.quarantineList = document.getElementById("vr-quarantine-list");
    els.qRefreshBtn = document.getElementById("vr-q-refresh-btn");
    els.qOpenBtn = document.getElementById("vr-q-open-btn");
    els.qCloseBtn = document.getElementById("vr-q-close-btn");

    // Modals
    els.purgeModal = document.getElementById("vr-purge-modal");
    els.purgeClose = document.getElementById("vr-purge-close");
    els.purgeDesc = document.getElementById("vr-purge-desc");
    els.purgeInput = document.getElementById("vr-purge-input");
    els.purgeError = document.getElementById("vr-purge-error");
    els.purgeCancel = document.getElementById("vr-purge-cancel");
    els.purgeConfirm = document.getElementById("vr-purge-confirm");

    els.detailsModal = document.getElementById("vr-details-modal");
    els.detailsClose = document.getElementById("vr-details-close");
    els.detailsTitle = document.getElementById("vr-details-title");
    els.detailsBody = document.getElementById("vr-details-body");
    els.detailsDone = document.getElementById("vr-details-done");

    // Pipeline Stage Pills
    els.stage1 = document.getElementById("vr-stage-1");
    els.stage2 = document.getElementById("vr-stage-2");
    els.stage3 = document.getElementById("vr-stage-3");
    els.stage4 = document.getElementById("vr-stage-4");

    // Telemetry Console Elements
    els.telemetryStrip = document.getElementById("vr-telemetry-strip");
    els.tickerCollector = document.getElementById("vr-ticker-collector");
    els.tickerPath = document.getElementById("vr-ticker-path");
    els.telemetryEntropy = document.getElementById("vr-telemetry-entropy");
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function formatCount(num) {
    return new Intl.NumberFormat().format(num || 0);
  }

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    let idx = 0;
    let val = n;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return (idx === 0 ? Math.round(val) : val.toFixed(1)) + " " + units[idx];
  }

  function getScanOptions() {
    const hiddenChecked = els.optHidden ? !!els.optHidden.checked : scanOptions.includeHiddenDirs;
    const adsChecked = els.optAds ? !!els.optAds.checked : scanOptions.scanAds;
    let mode = scanOptions.mode;
    if (mode === "custom" && !scanOptions.customFolder) {
      mode = "quick";
    }
    return {
      mode: mode,
      custom_roots: mode === "custom" && scanOptions.customFolder ? [scanOptions.customFolder] : [],
      include_hidden_dirs: hiddenChecked,
      scan_ads: adsChecked,
    };
  }

  function setModeUi(mode) {
    scanOptions.mode = mode;
    const map = [
      [els.modeQuick, "quick"],
      [els.modeDeep, "deep"],
      [els.modeCustom, "custom"],
    ];
    for (const [btn, key] of map) {
      if (!btn) continue;
      btn.classList.toggle("is-active", mode === key);
      btn.setAttribute("aria-pressed", mode === key ? "true" : "false");
    }
    updateCustomPathChip();
  }

  function updateCustomPathChip() {
    if (!els.customPathChip || !els.customPathText) return;
    if (scanOptions.customFolder) {
      els.customPathText.textContent = scanOptions.customFolder;
      els.customPathText.title = scanOptions.customFolder;
      els.customPathChip.classList.remove("hidden");
    } else {
      els.customPathText.textContent = "";
      els.customPathChip.classList.add("hidden");
    }
  }

  async function chooseCustomFolder() {
    try {
      const picked = await invoke("pick_scan_folder", {
        initialDir: scanOptions.customFolder || null,
      });
      if (picked && String(picked).trim()) {
        scanOptions.customFolder = String(picked).trim();
        setModeUi("custom");
        updateTelemetryStream("[SCOPE]", `Selected folder target: ${scanOptions.customFolder}`);
        if (els.phaseTicker) {
          els.phaseTicker.textContent = `Custom scope ready: ${scanOptions.customFolder} — click "Scan System for Threats".`;
        }
      } else if (scanOptions.mode === "custom" && !scanOptions.customFolder) {
        setModeUi("quick");
      }
    } catch (err) {
      if (els.phaseTicker) {
        els.phaseTicker.textContent = "Folder picker cancelled or unavailable: " + err;
      }
      if (scanOptions.mode === "custom" && !scanOptions.customFolder) {
        setModeUi("quick");
      }
    }
  }

  function syncCatState(state, progressPct) {
    if (!window.CureCat || !els.catComp) return;
    window.CureCat.setState(els.catComp, state);
    if (typeof progressPct === "number") {
      window.CureCat.setScanProgress(els.catComp, progressPct);
    }
  }

  function triggerCatSwat(nextState) {
    if (!window.CureCat || !els.catComp) return;
    window.CureCat.swat(els.catComp, nextState || (currentThreats.length <= 1 ? "clean" : "threat-found"));
  }

  function bumpVaultCounter() {
    if (!els.quarantineCount) return;
    els.quarantineCount.classList.remove("is-bumping");
    void els.quarantineCount.offsetWidth;
    els.quarantineCount.classList.add("is-bumping");
    setTimeout(() => {
      if (els.quarantineCount) els.quarantineCount.classList.remove("is-bumping");
    }, 450);
  }

  function showModalAnimated(modalEl, focusEl) {
    if (!modalEl) return;
    if (modalEl._closeTimer) {
      clearTimeout(modalEl._closeTimer);
      modalEl._closeTimer = null;
    }
    modalEl.classList.remove("is-closing");
    modalEl.classList.remove("hidden");
    if (focusEl) focusEl.focus();
  }

  function closeModalAnimated(modalEl) {
    if (!modalEl || modalEl.classList.contains("hidden")) return;
    if (modalEl._closeTimer) {
      clearTimeout(modalEl._closeTimer);
    }
    modalEl.classList.add("is-closing");
    modalEl._closeTimer = setTimeout(() => {
      modalEl._closeTimer = null;
      modalEl.classList.remove("is-closing");
      modalEl.classList.add("hidden");
    }, 170);
  }

  function setNeuralState(state) {
    const core = document.getElementById("vr-neural-core");
    const statusText = document.getElementById("neural-status-text");
    syncCatState(state);
    if (!core) return;
    core.classList.remove("is-scanning", "is-clean", "is-threat");
    if (state === "scanning") {
      core.classList.add("is-scanning");
      if (statusText) statusText.textContent = "SYNAPTIC PROBE: ACTIVE";
    } else if (state === "clean") {
      core.classList.add("is-clean");
      if (statusText) statusText.textContent = "NEURAL SHIELD: VERIFIED CLEAN";
    } else if (state === "threat-found") {
      core.classList.add("is-threat");
      if (statusText) statusText.textContent = "ANOMALY ISOLATED: THREAT CAUGHT";
    } else {
      if (statusText) statusText.textContent = "NEURAL CORTEX: ONLINE";
    }
  }

  function setStageState(stageNum, state) {
    const stageEl = document.getElementById("vr-stage-" + stageNum);
    if (!stageEl) return;
    stageEl.classList.remove("is-active", "is-verified");
    const iconEl = stageEl.querySelector(".vr-stage-status-icon");
    if (state === "active") {
      stageEl.classList.add("is-active");
      if (iconEl) iconEl.textContent = "◉";
    } else if (state === "verified") {
      stageEl.classList.add("is-verified");
      if (iconEl) iconEl.textContent = "✓";
    } else {
      if (iconEl) iconEl.textContent = "○";
    }
  }

  function updateTelemetryStream(collector, path) {
    if (els.tickerCollector && collector) {
      els.tickerCollector.textContent = collector;
    }
    if (els.tickerPath && path) {
      els.tickerPath.textContent = path;
    }
  }

  function updatePeakEntropy(entropy) {
    if (typeof entropy === "number" && entropy >= 0) {
      if (entropy > peakEntropyVal) {
        peakEntropyVal = entropy;
      }
      if (els.telemetryEntropy) {
        els.telemetryEntropy.textContent = peakEntropyVal.toFixed(2) + " bits/byte";
        els.telemetryEntropy.classList.remove("is-high", "is-mid", "is-low");
        if (peakEntropyVal > 7.2) {
          els.telemetryEntropy.classList.add("is-high");
        } else if (peakEntropyVal > 5.5) {
          els.telemetryEntropy.classList.add("is-mid");
        } else {
          els.telemetryEntropy.classList.add("is-low");
        }
      }
    }
  }

  function parseCoverageState(state) {
    if (state === "Checked") {
      return { kind: "ok", label: "Checked" };
    }
    if (state && typeof state === "object" && state.Partial) {
      return { kind: "warn", label: `Partial (${state.Partial.skipped} skipped)` };
    }
    if (state === "AccessDenied") {
      return { kind: "warn", label: "Access Denied" };
    }
    if (state === "NotChecked") {
      return { kind: "warn", label: "Not Checked" };
    }
    if (state === "Unavailable") {
      return { kind: "warn", label: "Unavailable" };
    }
    if (state === "CheckFailed") {
      return { kind: "warn", label: "Check Failed" };
    }
    return { kind: "warn", label: String(state || "Incomplete") };
  }

  function computeCoverageCompleteness(summary) {
    const rows = (summary && Array.isArray(summary.source_states) ? summary.source_states : []) || [];
    const incompleteRows = [];
    for (const row of rows) {
      const parsed = parseCoverageState(row && row.state);
      if (parsed.kind !== "ok") {
        incompleteRows.push({
          area: (row && row.area) || "Unknown area",
          label: parsed.label,
          detail: (row && row.detail) || "",
        });
      }
    }
    const cancelled = !!(summary && summary.cancelled);
    return {
      rows: rows,
      incompleteRows: incompleteRows,
      cancelled: cancelled,
      isComplete: !cancelled && incompleteRows.length === 0,
    };
  }

  function renderCoverageStrip(summary) {
    if (!els.coverageStrip) return;
    if (!summary) {
      els.coverageStrip.classList.add("hidden");
      return;
    }

    const cov = computeCoverageCompleteness(summary);
    const total = cov.rows.length;
    const checkedCount = total - cov.incompleteRows.length;

    els.coverageStrip.classList.remove("hidden");
    if (els.coverageBadge) {
      els.coverageBadge.classList.remove("is-complete", "is-incomplete");
      if (cov.cancelled) {
        els.coverageBadge.textContent = "CANCELLED · INCOMPLETE";
        els.coverageBadge.classList.add("is-incomplete");
      } else if (cov.isComplete) {
        els.coverageBadge.textContent = `COVERAGE COMPLETE (${checkedCount}/${total})`;
        els.coverageBadge.classList.add("is-complete");
      } else {
        els.coverageBadge.textContent = `INCOMPLETE (${checkedCount}/${total} CHECKED)`;
        els.coverageBadge.classList.add("is-incomplete");
      }
    }

    const modeLabel = (summary.scan_mode || scanOptions.mode || "quick").toUpperCase();
    const privLabel = summary.elevated ? "Elevated Admin" : "Standard User";
    if (els.coverageSummary) {
      if (cov.cancelled) {
        els.coverageSummary.textContent = "Scan was cancelled before every layer completed. Partial findings are shown below.";
      } else if (cov.isComplete) {
        els.coverageSummary.textContent = `${modeLabel} audit completed across all ${total} persistence and file inspection layers.`;
      } else {
        const names = cov.incompleteRows.slice(0, 3).map((r) => `${r.area} (${r.label})`).join(", ");
        const more = cov.incompleteRows.length > 3 ? ` +${cov.incompleteRows.length - 3} more` : "";
        els.coverageSummary.textContent = `Unreadable or skipped areas: ${names}${more}. Re-run elevated for complete visibility.`;
      }
    }

    if (els.coverageMeta) {
      const stats = [
        `Mode: ${modeLabel}`,
        privLabel,
        `${formatCount(summary.files_scanned || 0)} files`,
        `${formatCount(summary.hidden_files_seen || 0)} hidden/dot`,
        `${formatCount(summary.ads_streams_seen || 0)} NTFS ADS`,
      ];
      if (summary.hidden_processes_detected > 0) {
        stats.push(`${summary.hidden_processes_detected} hidden PID diff`);
      }
      els.coverageMeta.textContent = stats.join(" · ");
    }

    if (els.coverageChips) {
      els.coverageChips.replaceChildren();
      for (const row of cov.rows) {
        const parsed = parseCoverageState(row.state);
        const chip = document.createElement("span");
        chip.className = `vr-cov-chip ${parsed.kind === "ok" ? "is-ok" : "is-warn"}`;
        chip.title = `${row.area}: ${parsed.label}${row.detail ? " — " + row.detail : ""}`;
        chip.textContent = `${row.area}: ${row.detail || parsed.label}`;
        els.coverageChips.appendChild(chip);
      }
    }
  }

  async function refreshQuarantineCount() {
    try {
      const items = await invoke("list_quarantine");
      const active = Array.isArray(items)
        ? items.filter((r) => r && r.state === "Committed")
        : [];
      if (els.quarantineCount) {
        els.quarantineCount.textContent = String(active.length);
      }
      return Array.isArray(items) ? items : [];
    } catch (_) {
      return [];
    }
  }

  async function renderQuarantineVault() {
    if (!els.quarantineList) return;
    const records = await refreshQuarantineCount();
    const committed = records.filter((r) => r && r.state === "Committed");
    els.quarantineList.replaceChildren();

    if (committed.length === 0) {
      const empty = document.createElement("div");
      empty.className = "vr-q-empty";
      empty.textContent = "Quarantine Vault is empty. Safe-moved threats appear here with 1-click Undo recovery.";
      els.quarantineList.appendChild(empty);
      return;
    }

    for (const [idx, rec] of committed.entries()) {
      const row = document.createElement("div");
      row.className = "vr-q-row";
      row.dataset.id = rec.id;
      row.style.setProperty("--stagger-idx", String(Math.min(idx, 10)));

      const shaShort = rec.sha256_hex ? String(rec.sha256_hex).slice(0, 16) + "…" : "n/a";
      const aclText = rec.source === "ntfs-ads"
        ? "Host file preserved"
        : (rec.acl_captured ? "ACL saved" : "No ACL");
      const adsNote = Array.isArray(rec.security_notes)
        ? rec.security_notes.find((n) => String(n).includes("NTFS Alternate Data Stream"))
        : "";

      row.innerHTML = `
        <div class="vr-q-info">
          <div class="vr-q-topline">
            <span class="vr-pill vr-pill-quarantined">ISOLATED</span>
            <span class="vr-q-name">${escapeHtml(rec.name)}</span>
            <span class="vr-q-source">${escapeHtml(rec.source || "")}</span>
          </div>
          <div class="vr-q-path">Original: ${escapeHtml(rec.original_path)}</div>
          ${adsNote ? `<div class="vr-q-ads-note">${escapeHtml(adsNote)}</div>` : ""}
          <div class="vr-q-meta">
            <span>Size: ${escapeHtml(formatBytes(rec.file_size))}</span>
            <span>SHA-256: <code>${escapeHtml(shaShort)}</code></span>
            <span>${escapeHtml(aclText)}</span>
            <span>Archived: ${escapeHtml(rec.archived_at || "")}</span>
          </div>
        </div>
        <div class="vr-q-actions">
          <button class="vr-secondary-action-btn vr-q-undo-btn" type="button">Restore (Undo)</button>
          <button class="btn btn-danger vr-q-purge-btn" type="button">Delete Permanently…</button>
        </div>
      `;

      const undoBtn = row.querySelector(".vr-q-undo-btn");
      if (undoBtn) {
        undoBtn.addEventListener("click", async function () {
          undoBtn.disabled = true;
          undoBtn.textContent = "Restoring…";
          row.classList.add("is-restoring");
          try {
            await invoke("undo_entry", { id: rec.id });
            if (els.phaseTicker) {
              els.phaseTicker.textContent = `Restored ${rec.name} from Quarantine Vault.`;
            }
            bumpVaultCounter();
            setTimeout(renderQuarantineVault, 220);
          } catch (err) {
            row.classList.remove("is-restoring");
            undoBtn.disabled = false;
            undoBtn.textContent = "Restore (Undo)";
            if (els.phaseTicker) {
              els.phaseTicker.textContent = "Restore failed: " + err;
            }
          }
        });
      }

      const purgeBtn = row.querySelector(".vr-q-purge-btn");
      if (purgeBtn) {
        purgeBtn.addEventListener("click", function () {
          openPurgeModal(rec);
        });
      }

      els.quarantineList.appendChild(row);
    }
  }

  function setQuarantineVaultOpen(open) {
    quarantineVaultOpen = !!open;
    if (els.quarantinePanel) {
      els.quarantinePanel.classList.toggle("hidden", !quarantineVaultOpen);
    }
    if (els.quarantineToggleBtn) {
      els.quarantineToggleBtn.classList.toggle("is-active", quarantineVaultOpen);
    }
    if (quarantineVaultOpen) {
      renderQuarantineVault();
    }
  }

  function openPurgeModal(rec) {
    if (!els.purgeModal) return;
    purgeTargetId = rec.id;
    if (els.purgeDesc) {
      els.purgeDesc.textContent = `This will permanently destroy quarantined copy "${rec.name}" (${formatBytes(rec.file_size)}). Restoring afterward will be impossible.`;
    }
    if (els.purgeInput) {
      els.purgeInput.value = "";
    }
    if (els.purgeError) {
      els.purgeError.textContent = "";
      els.purgeError.classList.add("hidden");
    }
    if (els.purgeConfirm) {
      els.purgeConfirm.disabled = true;
      els.purgeConfirm.textContent = "Delete Permanently";
    }
    showModalAnimated(els.purgeModal, els.purgeInput);
  }

  function closePurgeModal() {
    closeModalAnimated(els.purgeModal);
    purgeTargetId = null;
  }

  async function submitPurgeModal() {
    if (!purgeTargetId || !els.purgeInput) return;
    const phrase = els.purgeInput.value.trim();
    if (phrase !== "DELETE") {
      if (els.purgeError) {
        els.purgeError.textContent = "Please type DELETE in all caps to confirm.";
        els.purgeError.classList.remove("hidden");
      }
      return;
    }

    if (els.purgeConfirm) {
      els.purgeConfirm.disabled = true;
      els.purgeConfirm.textContent = "Deleting…";
    }
    const purgedId = purgeTargetId;
    try {
      const removedName = await invoke("delete_quarantined_entry", {
        id: purgedId,
        confirmPhrase: phrase,
      });
      const purgedRow = els.quarantineList
        ? els.quarantineList.querySelector(`.vr-q-row[data-id="${CSS.escape(purgedId)}"]`)
        : null;
      if (purgedRow) purgedRow.classList.add("is-purging");
      closePurgeModal();
      if (els.phaseTicker) {
        els.phaseTicker.textContent = `Permanently purged quarantined item: ${removedName || "done"}`;
      }
      bumpVaultCounter();
      setTimeout(renderQuarantineVault, 220);
    } catch (err) {
      if (els.purgeError) {
        els.purgeError.textContent = String(err);
        els.purgeError.classList.remove("hidden");
      }
      if (els.purgeConfirm) {
        els.purgeConfirm.disabled = false;
        els.purgeConfirm.textContent = "Delete Permanently";
      }
    }
  }

  function closeDetailsModal() {
    closeModalAnimated(els.detailsModal);
  }

  async function openThreatDetails(threat) {
    if (!els.detailsModal || !els.detailsBody) return;
    if (els.detailsTitle) {
      els.detailsTitle.textContent = `Forensic Details — ${threat.name || "Artifact"}`;
    }
    els.detailsBody.replaceChildren();

    const loading = document.createElement("p");
    loading.className = "vr-details-loading";
    loading.textContent = "Inspecting file signature, hash, and persistence metadata…";
    els.detailsBody.appendChild(loading);
    showModalAnimated(els.detailsModal, els.detailsClose);

    let details = null;
    if (!threat.pid) {
      try {
        details = await invoke("entry_details", { id: threat.id });
      } catch (_) {
        details = null;
      }
    }

    els.detailsBody.replaceChildren();
    const grid = document.createElement("div");
    grid.className = "vr-details-grid";

    const rows = [
      ["Artifact Name", threat.name || "Unknown"],
      ["Location / Command", threat.path || "Unavailable"],
      ["Risk Score", `${threat.score || 0} (${threat.risk || "Unknown"})`],
      ["ATT&CK Technique", threat.attackId || "Unmapped"],
      ["Primary Evidence", threat.reason || "No detail captured"],
    ];

    if (details) {
      rows.push(["Authenticode Status", details.signature || "Unavailable"]);
      if (details.publisher) rows.push(["Signer / Publisher", details.publisher]);
      if (details.target_path) rows.push(["Resolved Target", details.target_path]);
      if (details.sha256_hex) rows.push(["SHA-256 Digest", details.sha256_hex]);
      if (details.file_size != null) rows.push(["File Size", formatBytes(details.file_size)]);
      if (details.shortcut) rows.push(["Shortcut Metadata", details.shortcut]);
      if (details.task) rows.push(["Task Metadata", details.task]);
    } else if (threat.pid) {
      rows.push(["Process ID", String(threat.pid)]);
    }

    for (const [label, value] of rows) {
      const k = document.createElement("div");
      k.className = "vr-detail-key";
      k.textContent = label;
      const v = document.createElement("div");
      v.className = "vr-detail-val";
      v.textContent = value;
      grid.appendChild(k);
      grid.appendChild(v);
    }

    if (threat.evidenceList && threat.evidenceList.length > 0) {
      const evHeader = document.createElement("div");
      evHeader.className = "vr-detail-key";
      evHeader.textContent = "All Evidence Items";
      const evBody = document.createElement("div");
      evBody.className = "vr-detail-val";
      const ul = document.createElement("ul");
      ul.className = "vr-detail-ev-list";
      for (const evItem of threat.evidenceList) {
        const li = document.createElement("li");
        li.textContent = `[${evItem.level || "Observed"}] ${evItem.detail || ""}`;
        ul.appendChild(li);
      }
      evBody.appendChild(ul);
      grid.appendChild(evHeader);
      grid.appendChild(evBody);
    }

    els.detailsBody.appendChild(grid);
  }

  function wire() {
    cacheEls();
    if (window.CureCat && els.catComp) {
      window.CureCat.render(els.catComp, "idle");
    }
    setNeuralState("idle");
    setModeUi(scanOptions.mode);
    refreshQuarantineCount();

    // Scope Pills
    if (els.modeQuick) {
      els.modeQuick.addEventListener("click", () => {
        setModeUi("quick");
        if (els.phaseTicker) els.phaseTicker.textContent = "Scope set to Quick Sweep (Persistence, Startup, Temp/Downloads, Shallow Dot-Dirs).";
      });
    }
    if (els.modeDeep) {
      els.modeDeep.addEventListener("click", () => {
        setModeUi("deep");
        if (els.phaseTicker) els.phaseTicker.textContent = "Scope set to Deep + Hidden (Recursive user folders, .hidden dirs, NTFS ADS, PE entropy).";
      });
    }
    if (els.modeCustom) {
      els.modeCustom.addEventListener("click", () => {
        if (!scanOptions.customFolder) {
          chooseCustomFolder();
        } else {
          setModeUi("custom");
        }
      });
    }
    if (els.pickFolderBtn) {
      els.pickFolderBtn.addEventListener("click", chooseCustomFolder);
    }
    if (els.customPathClear) {
      els.customPathClear.addEventListener("click", () => {
        scanOptions.customFolder = "";
        setModeUi("quick");
      });
    }
    if (els.optHidden) {
      els.optHidden.addEventListener("change", () => {
        scanOptions.includeHiddenDirs = !!els.optHidden.checked;
      });
    }
    if (els.optAds) {
      els.optAds.addEventListener("change", () => {
        scanOptions.scanAds = !!els.optAds.checked;
      });
    }

    // Cancel Scan Button
    if (els.cancelScanBtn) {
      els.cancelScanBtn.addEventListener("click", async () => {
        els.cancelScanBtn.disabled = true;
        if (els.phaseTicker) els.phaseTicker.textContent = "Cancelling scan cleanly…";
        try {
          await invoke("cancel_auto_scan");
        } catch (err) {
          console.error("Cancel scan failed:", err);
        }
      });
    }

    // Drop Test Threat Button
    if (els.dropTestBtn) {
      els.dropTestBtn.addEventListener("click", async function () {
        try {
          els.dropTestBtn.disabled = true;
          const path = await invoke("spawn_test_stealth_threat");
          if (els.phaseTicker) {
            els.phaseTicker.innerHTML = `<span class="vr-accent-warn"><strong>[TEST THREAT CREATED]</strong></span> Harmless test dropper written to <code class="vr-code-inline">${escapeHtml(path)}</code>. Click "Scan System for Threats" to catch it.`;
          }
          updateTelemetryStream("[TEST PAYLOAD]", `Dropped verification dropper: ${path}`);
          els.dropTestBtn.classList.add("is-flash-ok");
          setTimeout(() => {
            if (els.dropTestBtn) {
              els.dropTestBtn.disabled = false;
              els.dropTestBtn.classList.remove("is-flash-ok");
            }
          }, 1200);
        } catch (err) {
          if (els.phaseTicker) {
            els.phaseTicker.textContent = "Could not create test threat: " + err;
          }
          if (els.dropTestBtn) els.dropTestBtn.disabled = false;
        }
      });
    }

    // Export SARIF / JSON Report Button
    if (els.exportSarifBtn) {
      els.exportSarifBtn.addEventListener("click", async function (e) {
        try {
          els.exportSarifBtn.disabled = true;
          const labelSpan = els.exportSarifBtn.querySelector("span");
          const origText = labelSpan ? labelSpan.textContent : "Export SARIF";
          if (labelSpan) labelSpan.textContent = "Exporting...";
          const fmt = e.shiftKey || e.altKey ? "json" : "sarif";
          const outPath = await invoke("export_report", { format: fmt, redact: true });
          if (els.phaseTicker) {
            els.phaseTicker.innerHTML = `<span class="vr-accent-info"><strong>[${fmt.toUpperCase()} EXPORTED]</strong></span> Saved sanitized report to <code class="vr-code-inline">${escapeHtml(outPath)}</code>`;
          }
          if (labelSpan) labelSpan.textContent = "Exported!";
          setTimeout(() => {
            if (els.exportSarifBtn) {
              els.exportSarifBtn.disabled = false;
              if (labelSpan) labelSpan.textContent = origText;
            }
          }, 1500);
        } catch (err) {
          if (els.phaseTicker) els.phaseTicker.textContent = "Export failed: " + err;
          if (els.exportSarifBtn) els.exportSarifBtn.disabled = false;
        }
      });
    }

    // Custom Rules Folder Button
    if (els.customRulesBtn) {
      els.customRulesBtn.addEventListener("click", async function () {
        try {
          els.customRulesBtn.disabled = true;
          const path = await invoke("open_custom_rules_folder");
          if (els.phaseTicker) {
            els.phaseTicker.innerHTML = `<span class="vr-accent-info"><strong>[CUSTOM RULES]</strong></span> Opened rules directory <code class="vr-code-inline">${escapeHtml(path)}</code>.`;
          }
          setTimeout(() => {
            if (els.customRulesBtn) els.customRulesBtn.disabled = false;
          }, 1000);
        } catch (err) {
          if (els.phaseTicker) els.phaseTicker.textContent = "Could not open rules folder: " + err;
          if (els.customRulesBtn) els.customRulesBtn.disabled = false;
        }
      });
    }

    // Quarantine Vault toggles & controls
    if (els.quarantineToggleBtn) {
      els.quarantineToggleBtn.addEventListener("click", () => {
        setQuarantineVaultOpen(!quarantineVaultOpen);
      });
    }
    if (els.qRefreshBtn) {
      els.qRefreshBtn.addEventListener("click", renderQuarantineVault);
    }
    if (els.qOpenBtn) {
      els.qOpenBtn.addEventListener("click", async () => {
        try {
          await invoke("open_quarantine_folder");
        } catch (err) {
          if (els.phaseTicker) els.phaseTicker.textContent = "Could not open quarantine folder: " + err;
        }
      });
    }
    if (els.qCloseBtn) {
      els.qCloseBtn.addEventListener("click", () => setQuarantineVaultOpen(false));
    }

    // Modal handlers
    if (els.purgeInput) {
      els.purgeInput.addEventListener("input", () => {
        if (els.purgeConfirm) {
          els.purgeConfirm.disabled = els.purgeInput.value.trim() !== "DELETE";
        }
        if (els.purgeError) els.purgeError.classList.add("hidden");
      });
    }
    if (els.purgeConfirm) els.purgeConfirm.addEventListener("click", submitPurgeModal);
    if (els.purgeCancel) els.purgeCancel.addEventListener("click", closePurgeModal);
    if (els.purgeClose) els.purgeClose.addEventListener("click", closePurgeModal);

    if (els.detailsClose) els.detailsClose.addEventListener("click", closeDetailsModal);
    if (els.detailsDone) els.detailsDone.addEventListener("click", closeDetailsModal);

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        if (els.purgeModal && !els.purgeModal.classList.contains("hidden")) closePurgeModal();
        if (els.detailsModal && !els.detailsModal.classList.contains("hidden")) closeDetailsModal();
      }
    });

    // Safe-Move Quarantine All Threats (#vr-delete-all-btn kept for E2E compatibility)
    if (els.deleteAllBtn) {
      els.deleteAllBtn.addEventListener("click", async function () {
        if (!currentThreats.length) return;
        const origLabel = els.deleteAllBtn.textContent;
        els.deleteAllBtn.disabled = true;
        els.deleteAllBtn.textContent = "Quarantining…";
        setNeuralState("scanning");

        const safeIds = currentThreats.filter((t) => t.supportsSafeMove && !t.pid).map((t) => t.id);
        const manualCount = currentThreats.length - safeIds.length;
        if (safeIds.length === 0) {
          if (els.deleteAllBtn) {
            els.deleteAllBtn.disabled = false;
            els.deleteAllBtn.textContent = origLabel || "Quarantine All Safe-Move Threats";
          }
          setNeuralState("threat-found");
          if (els.phaseTicker) {
            els.phaseTicker.textContent = `${manualCount} detected item(s) require manual review (no file-backed entries eligible for Safe Move).`;
          }
          return;
        }
        triggerCatSwat("scanning");
        let outcome = null;
        try {
          outcome = await invoke("quarantine_all_threats", { ids: safeIds });
        } catch (err) {
          // Graceful fallback if single-item endpoint only
          outcome = { quarantined: [], manual_review_skipped: [], errors: [String(err)] };
          for (const t of [...currentThreats]) {
            if (!t.supportsSafeMove || t.pid) {
              outcome.manual_review_skipped.push(t.id);
              continue;
            }
            try {
              await invoke("quarantine_entry", { id: t.id, name: t.name, command: t.path });
              outcome.quarantined.push(t.id);
            } catch (e) {
              outcome.errors.push(`${t.name}: ${e}`);
            }
          }
        }

        const movedSet = new Set(outcome && outcome.quarantined ? outcome.quarantined : []);
        currentThreats = currentThreats.filter((t) => !movedSet.has(t.id));
        updateThreatCount(currentThreats.length);
        await refreshQuarantineCount();
        if (movedSet.size > 0) bumpVaultCounter();
        if (quarantineVaultOpen) await renderQuarantineVault();

        const movedCount = movedSet.size;
        const skippedCount =
          manualCount + (outcome && outcome.manual_review_skipped ? outcome.manual_review_skipped.length : 0);
        const errCount = (outcome && outcome.errors ? outcome.errors.length : 0);

        if (els.deleteAllBtn) {
          els.deleteAllBtn.disabled = false;
          els.deleteAllBtn.textContent = origLabel || "Quarantine All Safe-Move Threats";
        }

        if (currentThreats.length === 0) {
          showCleanState();
          if (els.phaseTicker) {
            els.phaseTicker.textContent = `Safely quarantined ${movedCount} item(s). Open Quarantine Vault anytime to Undo or purge.`;
          }
        } else {
          renderThreatList();
          if (els.threatsBadge) {
            els.threatsBadge.textContent = `${currentThreats.length} Remaining`;
          }
          setNeuralState("threat-found");
          if (els.phaseTicker) {
            els.phaseTicker.textContent = `Quarantined ${movedCount} item(s). ${skippedCount} item(s) require manual review; ${errCount} error(s).`;
          }
        }
      });
    }
  }

  function startScanUi() {
    isScanning = true;
    liveScannedCount = 0;
    peakEntropyVal = 0.0;
    lastSummary = null;
    clearChoreography();
    cacheEls();
    setNeuralState("scanning");
    syncCatState("scanning", 10);

    const oldSkel = document.getElementById("vr-scan-skeleton");
    if (oldSkel) oldSkel.remove();
    const resHost = document.getElementById("rescue-results");
    if (resHost) {
      const skel = document.createElement("div");
      skel.id = "vr-scan-skeleton";
      skel.className = "cure-shimmer-card";
      skel.innerHTML = '<div class="cure-shimmer-bar"></div><div class="cure-shimmer-bar short"></div>';
      resHost.insertBefore(skel, resHost.firstChild);
    }

    if (els.startBtn) els.startBtn.disabled = true;
    if (els.startBtnText) els.startBtnText.textContent = "Scanning System...";
    if (els.cancelScanBtn) {
      els.cancelScanBtn.classList.remove("hidden");
      els.cancelScanBtn.disabled = false;
    }
    if (els.progressBar) els.progressBar.style.width = "10%";
    if (els.phaseTicker) els.phaseTicker.textContent = "Initializing heuristic engines, hidden-dir walker & forensic telemetry...";
    if (els.idleCard) els.idleCard.classList.add("hidden");
    if (els.cleanCard) els.cleanCard.classList.add("hidden");
    if (els.threatsContainer) els.threatsContainer.classList.add("hidden");
    if (els.coverageStrip) els.coverageStrip.classList.add("hidden");

    setStageState(1, "active");
    setStageState(2, "idle");
    setStageState(3, "idle");
    setStageState(4, "idle");

    updateTelemetryStream("[MEMORY]", "Inspecting active processes, kernel diff & masquerading...");
    if (els.telemetryEntropy) {
      els.telemetryEntropy.textContent = "0.00 bits/byte";
      els.telemetryEntropy.classList.remove("is-high", "is-mid");
      els.telemetryEntropy.classList.add("is-low");
    }

    if (els.inspectedVal) els.inspectedVal.textContent = "0";
    if (els.findingsVal) els.findingsVal.textContent = "0";
    if (els.kpiThreatsCard) els.kpiThreatsCard.classList.remove("has-threats");

    scanStartTime = performance.now();
    clearInterval(elapsedTimer);
    elapsedTimer = setInterval(() => {
      const secs = ((performance.now() - scanStartTime) / 1000).toFixed(1);
      if (els.elapsedVal) els.elapsedVal.textContent = secs + "s";
    }, 100);

    stageChoreographyTimers.push(
      setTimeout(() => {
        setStageState(1, "verified");
        setStageState(2, "active");
        if (els.progressBar) els.progressBar.style.width = "35%";
        updateTelemetryStream("[PERSISTENCE]", "Auditing Registry Run keys, Startup folders & Tasks");
      }, 450)
    );

    stageChoreographyTimers.push(
      setTimeout(() => {
        setStageState(2, "verified");
        setStageState(3, "active");
        if (els.progressBar) els.progressBar.style.width = "65%";
        updateTelemetryStream("[FILES & ADS]", "Walking hidden dot-folders, NTFS ADS streams & PE sections...");
      }, 950)
    );

    stageChoreographyTimers.push(
      setTimeout(() => {
        setStageState(3, "verified");
        setStageState(4, "active");
        if (els.progressBar) els.progressBar.style.width = "88%";
        updateTelemetryStream("[LOLBINS]", "De-obfuscating script cradles & Base64 payloads...");
      }, 1450)
    );

    stageChoreographyTimers.push(
      setTimeout(() => {
        setStageState(4, "verified");
        choreographyFinished = true;
        if (pendingScanDone) {
          const s = pendingScanSummary;
          const e = pendingScanError;
          pendingScanSummary = null;
          pendingScanDone = false;
          pendingScanError = "";
          finalizeScan(s, e);
        }
      }, 1850)
    );
  }

  function onProgress(payload) {
    if (!payload) return;
    cacheEls();

    if (typeof payload.count === "number") {
      liveScannedCount = Math.max(liveScannedCount, payload.count);
    } else if (payload.stage === "item-scanned") {
      liveScannedCount++;
    }
    if (els.inspectedVal) {
      els.inspectedVal.textContent = formatCount(liveScannedCount);
    }

    if (payload.message && els.phaseTicker) {
      els.phaseTicker.textContent = payload.message;
    }

    if (payload.stage === "pipeline-stage") {
      if (typeof payload.pipeline_stage === "number" && choreographyFinished) {
        setStageState(payload.pipeline_stage, payload.state);
      }
    } else if (payload.stage === "telemetry") {
      if (payload.collector || payload.path) {
        updateTelemetryStream(payload.collector, payload.path);
      }
      if (typeof payload.entropy === "number") {
        updatePeakEntropy(payload.entropy);
      }
    } else if (payload.stage === "item-scanned") {
      updateTelemetryStream(`[${(payload.source || "PERSISTENCE").toUpperCase()}]`, payload.location || payload.name || "");
    }

    const stageWidths = {
      registry: "20%",
      startup: "35%",
      tasks: "48%",
      services: "60%",
      "process-scan": "72%",
      "ransom-detect": "82%",
      "heuristic-sweep": "92%",
      done: "100%",
    };

    if (payload.stage && stageWidths[payload.stage] && els.progressBar && choreographyFinished) {
      els.progressBar.style.width = stageWidths[payload.stage];
      syncCatState("scanning", parseInt(stageWidths[payload.stage], 10));
    }
  }

  function onScanDone(summary, errorText) {
    if (!choreographyFinished) {
      pendingScanSummary = summary || null;
      pendingScanError = errorText || "";
      pendingScanDone = true;
      return;
    }
    finalizeScan(summary, errorText);
  }

  function finalizeScan(summary, errorText) {
    isScanning = false;
    lastSummary = summary || null;
    clearInterval(elapsedTimer);
    cacheEls();
    const skel = document.getElementById("vr-scan-skeleton");
    if (skel) skel.remove();

    if (els.startBtn) els.startBtn.disabled = false;
    if (els.startBtnText) els.startBtnText.textContent = "Scan Again";
    if (els.cancelScanBtn) {
      els.cancelScanBtn.classList.add("hidden");
      els.cancelScanBtn.disabled = false;
    }
    if (els.progressBar) els.progressBar.style.width = "100%";

    if (!summary) {
      setStageState(1, "idle");
      setStageState(2, "idle");
      setStageState(3, "idle");
      setStageState(4, "idle");
      const duration = ((performance.now() - scanStartTime) / 1000).toFixed(1);
      if (els.elapsedVal) els.elapsedVal.textContent = duration + "s";
      if (els.inspectedVal) els.inspectedVal.textContent = "0";
      currentThreats = [];
      updateThreatCount(0);
      if (els.threatsContainer) els.threatsContainer.classList.add("hidden");
      if (els.idleCard) els.idleCard.classList.add("hidden");
      if (els.cleanCard) els.cleanCard.classList.remove("hidden");
      if (els.cleanTitle) els.cleanTitle.textContent = "Scan Incomplete — Collection Failed";
      if (els.cleanSub) {
        els.cleanSub.textContent = errorText
          ? "Scan error: " + errorText
          : "This run did not produce a verified result and is NOT reported as clean.";
      }
      if (els.phaseTicker) els.phaseTicker.textContent = "Scan failed — coverage is INCOMPLETE.";
      updateTelemetryStream("[SCAN FAILED]", errorText || "Collection failed before completing inspection");
      setNeuralState("idle");
      syncCatState("idle", 0);
      return;
    }

    setStageState(1, "verified");
    setStageState(2, "verified");
    setStageState(3, "verified");
    setStageState(4, "verified");

    const duration = ((performance.now() - scanStartTime) / 1000).toFixed(1);
    if (els.elapsedVal) els.elapsedVal.textContent = duration + "s";

    const total = (summary && summary.total) || 0;
    if (els.inspectedVal) els.inspectedVal.textContent = formatCount(total);

    renderCoverageStrip(summary);

    const review = (summary && summary.suspicious_for_review) || [];
    const procs = (summary && summary.process_findings) || [];

    currentThreats = [];

    function isSafeItem(name, path) {
      const s = ((name || "") + " " + (path || "")).toLowerCase();
      if (
        s.includes("cure-watch.exe") ||
        s.includes("cure.exe") ||
        s.includes("cure_gui.exe") ||
        s.includes("cure-gui.exe") ||
        s.includes("cure-cli.exe")
      ) {
        return true;
      }
      if (name && name.toLowerCase() === "desktop.ini") {
        return true;
      }
      return false;
    }

    for (const r of review) {
      const entry = r.entry || {};
      if (isSafeItem(entry.name, entry.command || entry.location)) {
        continue;
      }
      const ev = (r.evidence && r.evidence[0] && r.evidence[0].detail) || "Persistence hook flagged for review";

      let cradle = "";
      let decoded = "";
      let entropyVal = "";
      const attackId = (r.attack && r.attack.id) || "";

      if (r.evidence && Array.isArray(r.evidence)) {
        for (const evItem of r.evidence) {
          const d = (evItem && evItem.detail) || "";
          if (d.startsWith("Captured cradle: ")) {
            cradle = d.substring(17).trim();
          } else if (d.startsWith("Decoded payload: ")) {
            decoded = d.substring(17).trim();
          } else if (d.includes("entropy: ")) {
            const m = d.match(/entropy:\s*([\d\.]+)/i);
            if (m) entropyVal = m[1];
          }
        }
      }

      if (!cradle && entry.command && (
        entry.command.toLowerCase().includes("powershell") ||
        entry.command.toLowerCase().includes("certutil") ||
        entry.command.toLowerCase().includes("mshta") ||
        entry.command.toLowerCase().includes("regsvr32") ||
        entry.command.toLowerCase().includes("cmd.exe")
      )) {
        cradle = entry.command;
      }

      if (!decoded && cradle && (cradle.toLowerCase().includes("-encodedcommand") || cradle.toLowerCase().includes(" -enc "))) {
        try {
          const match = cradle.match(/-EncodedCommand\s+([A-Za-z0-9+/=]+)/i) || cradle.match(/-enc\s+([A-Za-z0-9+/=]+)/i);
          if (match && match[1]) {
            const binStr = atob(match[1]);
            let plain = "";
            if (binStr.length >= 2 && binStr.charCodeAt(1) === 0) {
              for (let i = 0; i < binStr.length; i += 2) {
                plain += binStr.charAt(i);
              }
            } else {
              plain = binStr;
            }
            decoded = `Decoded Base64: "${plain}" | Hidden Window execution cradle`;
          }
        } catch (_) {}
      }

      const srcName = String(entry.source || "");
      const cmdStr = String(entry.command || "");
      const locStr = String(entry.location || "");
      const isAds =
        srcName === "FileHeuristic" &&
        cmdStr.length > locStr.length + 1 &&
        cmdStr.toLowerCase().startsWith(locStr.toLowerCase() + ":");
      const supportsSafeMove =
        srcName === "StartupFolder" ||
        srcName === "FileHeuristic" ||
        srcName === "ScheduledTask";

      currentThreats.push({
        id: entry.id || ("threat-" + Math.random().toString(36).substring(2)),
        name: entry.name || "Unknown Threat",
        source: srcName,
        isAds: isAds,
        path: entry.command || entry.location || "",
        reason: ev,
        cradle: cradle,
        decoded: decoded,
        entropy: entropyVal,
        attackId: attackId,
        score: r.score || 90,
        risk: r.risk || "HighRisk",
        pid: null,
        supportsSafeMove: supportsSafeMove,
        evidenceList: Array.isArray(r.evidence) ? r.evidence : [],
      });
    }

    for (const p of procs) {
      if (isSafeItem(p.name, p.exe_path)) {
        continue;
      }
      const ev = (p.evidence && p.evidence[0] && p.evidence[0].detail) || "Suspicious or unsigned running process";
      currentThreats.push({
        id: "proc-" + p.pid,
        name: p.name || "Process",
        source: "Process",
        path: p.exe_path || ("PID " + p.pid),
        reason: ev,
        cradle: `Process: ${p.name} (PID ${p.pid})`,
        decoded: "Unsigned / Masqueraded Memory Process Execution",
        entropy: "",
        attackId: "T1057",
        score: p.score || 85,
        risk: p.risk || "HighRisk",
        pid: p.pid,
        supportsSafeMove: false,
        evidenceList: Array.isArray(p.evidence) ? p.evidence : [],
      });
    }

    updateThreatCount(currentThreats.length);
    refreshQuarantineCount();

    updateTelemetryStream(
      summary && summary.cancelled ? "[SCAN CANCELLED]" : "[AUDIT COMPLETE]",
      `${formatCount(total)} items · ${formatCount((summary && summary.files_scanned) || 0)} files · ${currentThreats.length} threat(s)`
    );

    if (currentThreats.length === 0) {
      showCleanState();
    } else {
      showThreatsState();
    }
  }

  function updateThreatCount(count) {
    if (els.findingsVal) els.findingsVal.textContent = String(count);
    if (els.kpiThreatsCard) {
      els.kpiThreatsCard.classList.toggle("has-threats", count > 0);
    }
    if (els.threatsBadge) {
      els.threatsBadge.textContent = `${count} Threat${count === 1 ? "" : "s"}`;
    }
    if (!isScanning && lastSummary) {
      const total = lastSummary.total || 0;
      const filesScanned = lastSummary.files_scanned || 0;
      updateTelemetryStream(
        lastSummary.cancelled ? "[SCAN CANCELLED]" : "[AUDIT COMPLETE]",
        `${formatCount(total)} items · ${formatCount(filesScanned)} files · ${count} active threat(s)`
      );
      if (els.phaseTicker && count > 0) {
        els.phaseTicker.textContent = `${count} active threat(s) remaining for review.`;
      }
    }
  }

  function showCleanState() {
    if (els.cleanCard) els.cleanCard.classList.remove("hidden");
    if (els.threatsContainer) els.threatsContainer.classList.add("hidden");
    if (els.idleCard) els.idleCard.classList.add("hidden");

    const cov = computeCoverageCompleteness(lastSummary);
    if (cov.cancelled) {
      if (els.cleanTitle) els.cleanTitle.textContent = "Scan Cancelled — Coverage Incomplete";
      if (els.cleanSub) els.cleanSub.textContent = "Inspection stopped early before finishing all roots and persistence collectors.";
      if (els.phaseTicker) els.phaseTicker.textContent = "Scan cancelled — partial results recorded.";
      setNeuralState("idle");
      return;
    }

    if (!cov.isComplete && lastSummary) {
      const skippedNames = cov.incompleteRows.map((r) => `${r.area} (${r.label})`).join(", ");
      if (els.cleanTitle) els.cleanTitle.textContent = "No Threats Found in Checked Areas (INCOMPLETE)";
      if (els.cleanSub) els.cleanSub.textContent = `Some areas could not be fully checked: ${skippedNames}.`;
      if (els.phaseTicker) els.phaseTicker.textContent = "0 findings in checked areas — see coverage banner for skipped/unreadable items.";
      setNeuralState("idle");
      return;
    }

    if (els.cleanTitle) els.cleanTitle.textContent = "System Clean — No Hidden Threats Found";
    if (els.cleanSub) els.cleanSub.textContent = "All checked layers, persistence hooks, and inspected user locations passed audit.";
    if (els.phaseTicker) els.phaseTicker.textContent = "Scan complete — zero hidden threats found.";
    setNeuralState("clean");
  }

  function showThreatsState() {
    if (els.cleanCard) els.cleanCard.classList.add("hidden");
    if (els.idleCard) els.idleCard.classList.add("hidden");
    if (els.threatsContainer) els.threatsContainer.classList.remove("hidden");
    if (els.threatsBadge) els.threatsBadge.textContent = `${currentThreats.length} Threat${currentThreats.length === 1 ? "" : "s"}`;
    if (els.phaseTicker) els.phaseTicker.textContent = `${currentThreats.length} threat(s) detected. Review forensic proof and quarantine safely below.`;
    setNeuralState("threat-found");

    renderThreatList();
  }

  function renderThreatList() {
    if (!els.threatsList) return;
    els.threatsList.replaceChildren();

    for (const [idx, t] of currentThreats.entries()) {
      const row = document.createElement("div");
      row.className = "vr-threat-row";
      row.dataset.id = t.id;
      row.style.setProperty("--stagger-idx", String(Math.min(idx, 12)));

      const isCrit = (t.risk || "").toLowerCase().includes("high") || t.score >= 90;
      const pillClass = isCrit ? "vr-pill-critical" : "vr-pill-suspicious";
      const pillLabel = isCrit ? "CRITICAL" : "SUSPICIOUS";

      let proofBoxHtml = "";
      if (t.cradle || t.decoded || t.entropy) {
        proofBoxHtml = `
          <div class="vr-proof-box">
            <div class="vr-proof-header">
              <span class="vr-proof-tag">FORENSIC DE-OBFUSCATION &amp; TELEMETRY PROOF</span>
              ${t.attackId ? `<span class="vr-proof-attack">ATT&amp;CK: ${escapeHtml(t.attackId)}</span>` : ""}
            </div>
            ${t.cradle ? `
              <div class="vr-proof-section">
                <span class="vr-proof-label">CAPTURED CRADLE / TRIGGER:</span>
                <pre class="vr-proof-code"><code>${escapeHtml(t.cradle)}</code></pre>
              </div>
            ` : ""}
            ${t.decoded ? `
              <div class="vr-proof-section">
                <span class="vr-proof-label">DE-OBFUSCATED PAYLOAD:</span>
                <pre class="vr-proof-code vr-proof-decoded"><code>${escapeHtml(t.decoded)}</code></pre>
              </div>
            ` : ""}
            ${t.entropy ? `
              <div class="vr-proof-section">
                <span class="vr-proof-label">SHANNON ENTROPY:</span>
                <span class="vr-proof-entropy">${escapeHtml(t.entropy)} bits/byte (High Density / Packed Anomaly)</span>
              </div>
            ` : ""}
          </div>
        `;
      }

      const safeMoveActionHtml = t.supportsSafeMove
        ? `<button class="btn vr-btn-quarantine vr-btn-quarantine-primary vr-card-del-btn" type="button" title="Safely isolates file in Quarantine Vault with 1-click Undo restore">
            <span>Quarantine (Safe Move)</span>
          </button>`
        : `<span class="vr-manual-pill" title="Process or registry-backed item requires manual verification before terminating or editing">Manual Review Only</span>`;

      row.innerHTML = `
        <div class="vr-threat-info">
          <div class="vr-threat-topline">
            <span class="vr-pill ${pillClass}">${pillLabel}</span>
            <span class="vr-threat-name">${escapeHtml(t.name)}</span>
            ${t.source ? `<span class="vr-threat-source">${escapeHtml(t.source)}</span>` : ""}
            ${t.isAds ? `<span class="vr-badge-ads" title="Isolates hidden stream only; host file stays intact">NTFS ADS STREAM · Host preserved</span>` : ""}
            ${!t.cradle && !t.decoded && !t.entropy && t.attackId ? `<span class="vr-proof-attack">ATT&amp;CK: ${escapeHtml(t.attackId)}</span>` : ""}
            ${t.pid ? `<span class="vr-threat-pid">PID ${t.pid}</span>` : ""}
          </div>
          <div class="vr-detection-badges">
            <span class="vr-badge-defender" title="Obfuscated payloads, LOLBins, or hidden attributes caught by static/behavioral inspection">
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
              STATIC SIGNATURE EVASION DETECTED
            </span>
            <span class="vr-badge-cure" title="Flagged by C.U.R.E local heuristics">
              <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5"><polyline points="20 6 9 17 4 12"/></svg>
              C.U.R.E HEURISTIC ENGINE
            </span>
          </div>
          <div class="vr-threat-path">${escapeHtml(t.path)}</div>
          <div class="vr-threat-reason">
            <strong>Why C.U.R.E Caught It:</strong> ${escapeHtml(t.reason)}
          </div>
          ${proofBoxHtml}
        </div>
        <div class="vr-threat-actions">
          ${safeMoveActionHtml}
          <div class="vr-threat-secondary-actions">
            <button class="vr-secondary-action-btn vr-btn-details" type="button">Details</button>
            <button class="vr-secondary-action-btn vr-btn-reveal" type="button">Reveal</button>
          </div>
        </div>
      `;

      const quarBtn = row.querySelector(".vr-btn-quarantine");
      if (quarBtn) {
        quarBtn.addEventListener("click", async function () {
          quarBtn.disabled = true;
          quarBtn.textContent = "Quarantining…";
          row.classList.add("row-swatting");
          triggerCatSwat(currentThreats.length <= 1 ? "clean" : "threat-found");
          try {
            await invoke("quarantine_entry", {
              id: t.id,
              name: t.name,
              command: t.path,
            });
            row.classList.add("row-deleted");
            setTimeout(async () => {
              row.remove();
              currentThreats = currentThreats.filter((item) => item.id !== t.id);
              updateThreatCount(currentThreats.length);
              await refreshQuarantineCount();
              bumpVaultCounter();
              if (quarantineVaultOpen) await renderQuarantineVault();
              if (els.threatsBadge) {
                els.threatsBadge.textContent = `${currentThreats.length} Threat${currentThreats.length === 1 ? "" : "s"}`;
              }
              if (currentThreats.length === 0) {
                showCleanState();
              }
            }, 260);
          } catch (err) {
            row.classList.remove("row-swatting");
            quarBtn.disabled = false;
            quarBtn.textContent = "Retry Quarantine";
            let lockNotice = row.querySelector(".vr-file-lock-notice");
            if (!lockNotice) {
              lockNotice = document.createElement("div");
              lockNotice.className = "vr-file-lock-notice";
              const infoCol = row.querySelector(".vr-threat-info");
              if (infoCol) infoCol.appendChild(lockNotice);
            }
            lockNotice.textContent = `Could not move file safely: ${err}. Close any program holding this handle or inspect via Reveal.`;
          }
        });
      }

      const detailsBtn = row.querySelector(".vr-btn-details");
      if (detailsBtn) {
        detailsBtn.addEventListener("click", () => openThreatDetails(t));
      }

      const revealBtn = row.querySelector(".vr-btn-reveal");
      if (revealBtn) {
        revealBtn.addEventListener("click", async () => {
          try {
            await invoke("reveal_location", { id: t.id });
          } catch (err) {
            if (els.phaseTicker) {
              els.phaseTicker.textContent = "Reveal failed: " + err;
            }
          }
        });
      }

      els.threatsList.appendChild(row);
    }
  }

  window.CureVirusRescueClean = {
    init: wire,
    startScan: startScanUi,
    onProgress: onProgress,
    onScanDone: onScanDone,
    getScanOptions: getScanOptions,
    refreshQuarantine: renderQuarantineVault,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire);
  } else {
    wire();
  }
})();
