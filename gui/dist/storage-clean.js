/**
 * C.U.R.E — Page 3: Storage & Move Clean Controller
 * 1-Click Drive Scanner, True Highest Space Consumers, Fast Move/Delete & Leftovers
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

  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) return "0 B";
    const k = 1024;
    const sizes = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return (bytes / Math.pow(k, i)).toFixed(i >= 2 ? 1 : 0) + " " + sizes[i];
  }

  const state = {
    drives: [],
    selectedDrive: "C:\\",
    lastScan: null,
    isScanning: false,
    consumers: [],
    allConsumers: [],
    hiddenConsumers: [],
    leftovers: [],
    depthMode: "quick",
    customFolder: "",
    activeFilter: "all",
  };

  const els = {};

  function isDotOrHiddenPath(p, hiddenFlag) {
    if (hiddenFlag) return true;
    const norm = String(p || "").replace(/\//g, "\\");
    const parts = norm.split("\\");
    return parts.some((seg) => seg.length > 1 && seg.startsWith(".")) || /\\appdata\\/i.test(norm);
  }

  function cacheEls() {
    els.catComp = document.getElementById("sm-cat-companion");
    els.drivesGrid = document.getElementById("sm-drives-grid");
    els.scanBtn = document.getElementById("sm-scan-now");
    els.scanBtnText = document.getElementById("sm-scan-btn-text");
    els.cancelBtn = document.getElementById("sm-scan-cancel");
    els.progressBar = document.getElementById("sm-progress-bar");
    els.phaseTicker = document.getElementById("sm-phase-ticker");

    // Options & Filter Bar
    els.modeQuick = document.getElementById("sm-mode-quick");
    els.modeDeep = document.getElementById("sm-mode-deep");
    els.pickFolderBtn = document.getElementById("sm-pick-folder-btn");
    els.customRootChip = document.getElementById("sm-custom-root-chip");
    els.customRootText = document.getElementById("sm-custom-root-text");
    els.customRootClear = document.getElementById("sm-custom-root-clear");
    els.filterBar = document.getElementById("sm-filter-bar");

    // Coverage & Duplicates
    els.coverageStrip = document.getElementById("sm-coverage-strip");
    els.covBadge = document.getElementById("sm-cov-badge");
    els.covSummary = document.getElementById("sm-cov-summary");
    els.covMeta = document.getElementById("sm-cov-meta");
    els.dupesSection = document.getElementById("sm-duplicates-section");
    els.dupesSubtitle = document.getElementById("sm-dupes-subtitle");
    els.dupesBadge = document.getElementById("sm-dupes-badge");
    els.dupesList = document.getElementById("sm-dupes-list");

    // KPI Cards
    els.kpiCapacityVal = document.getElementById("sm-kpi-capacity-val");
    els.kpiCapacitySub = document.getElementById("sm-kpi-capacity-sub");
    els.kpiConsumersVal = document.getElementById("sm-kpi-consumers-val");
    els.kpiConsumersSub = document.getElementById("sm-kpi-consumers-sub");
    els.kpiLeftoversVal = document.getElementById("sm-kpi-leftovers-val");
    els.kpiLeftoversSub = document.getElementById("sm-kpi-leftovers-sub");

    // Highest Consumers
    els.consumersBadge = document.getElementById("sm-consumers-badge");
    els.consumersIdle = document.getElementById("sm-consumers-idle");
    els.consumersList = document.getElementById("sm-consumers-list");

    // Leftovers
    els.dropTestLeftover = document.getElementById("sm-drop-test-leftover");
    els.rescanLeftovers = document.getElementById("sm-rescan-leftovers");
    els.leftoversList = document.getElementById("sm-leftovers-list");
  }

  function updateScanTargetButton() {
    if (!els.scanBtnText) return;
    if (state.customFolder) {
      const leaf = state.customFolder.split(/[\\/]/).filter(Boolean).pop() || state.customFolder;
      els.scanBtnText.textContent = "Scan Folder (" + leaf + ")";
    } else {
      els.scanBtnText.textContent = "Scan Selected Drive (" + state.selectedDrive + ")";
    }
  }

  function setDepthMode(mode) {
    state.depthMode = mode === "deep" ? "deep" : "quick";
    if (els.modeQuick) {
      const active = state.depthMode === "quick";
      els.modeQuick.classList.toggle("is-active", active);
      els.modeQuick.setAttribute("aria-pressed", active ? "true" : "false");
    }
    if (els.modeDeep) {
      const active = state.depthMode === "deep";
      els.modeDeep.classList.toggle("is-active", active);
      els.modeDeep.setAttribute("aria-pressed", active ? "true" : "false");
    }
  }

  async function loadDrives() {
    try {
      const roots = await invoke("storage_available_roots", {});
      const seenLetters = new Set();
      const drives = (roots || []).filter(function (r) {
        const letter = (r.path || "").substring(0, 2).toUpperCase();
        if (!letter.endsWith(":") || seenLetters.has(letter)) return false;
        seenLetters.add(letter);
        return r.is_drive || (r.path && r.path.length <= 3 && r.path.includes(":"));
      });
      state.drives = drives.length ? drives : [
        { path: "C:\\", label: "Drive C", is_drive: true, total_bytes: 512 * 1024 * 1024 * 1024, free_bytes: 64 * 1024 * 1024 * 1024 }
      ];
      renderDrives();
      updateCapacityKPI();
      loadMftGeometry(state.selectedDrive);
    } catch (e) {
      console.warn("Failed to load drives via storage_available_roots:", e);
      state.drives = [
        { path: "C:\\", label: "Drive C", is_drive: true, total_bytes: 512 * 1024 * 1024 * 1024, free_bytes: 64 * 1024 * 1024 * 1024 }
      ];
      renderDrives();
      updateCapacityKPI();
      loadMftGeometry(state.selectedDrive);
    }
  }

  function renderDrives() {
    if (!els.drivesGrid) return;
    els.drivesGrid.textContent = "";

    state.drives.forEach(function (drive) {
      const card = document.createElement("div");
      card.className = "sm-drive-card" + (drive.path === state.selectedDrive ? " is-selected" : "");

      const top = document.createElement("div");
      top.className = "sm-drive-top";

      const letter = document.createElement("span");
      letter.className = "sm-drive-letter";
      letter.textContent = drive.path;

      const tag = document.createElement("span");
      tag.className = "sm-drive-tag";
      const isSys = drive.path.toUpperCase().startsWith("C:");
      tag.textContent = isSys ? "System SSD" : (drive.label || "Data Drive");

      top.append(letter, tag);

      const total = drive.total_bytes || 1;
      const free = drive.free_bytes || 0;
      const used = Math.max(0, total - free);
      const pct = Math.min(100, Math.max(0, (used / total) * 100));

      const meter = document.createElement("div");
      meter.className = "sm-drive-meter";
      const fill = document.createElement("div");
      fill.className = "sm-drive-fill" + (pct > 88 ? " is-high" : "");
      fill.style.setProperty("--drive-scale", (pct / 100).toFixed(4));
      meter.appendChild(fill);

      const space = document.createElement("div");
      space.className = "sm-drive-space";
      space.textContent = fmtBytes(free) + " free of " + fmtBytes(total);

      card.append(top, meter, space);

      card.addEventListener("click", function () {
        state.selectedDrive = drive.path;
        state.customFolder = "";
        if (els.customRootChip) els.customRootChip.classList.add("hidden");
        document.querySelectorAll(".sm-drive-card").forEach(function (c) {
          c.classList.remove("is-selected");
        });
        card.classList.add("is-selected");
        updateScanTargetButton();
        updateCapacityKPI();
        loadMftGeometry(drive.path);
      });

      els.drivesGrid.appendChild(card);
    });
  }

  function updateOculusActiveDrive(drive) {
    const activeTitle = document.getElementById("sm-active-drive-title");
    const activeSub = document.getElementById("sm-active-drive-sub");
    if (!activeTitle) return;
    const path = (drive && drive.path) || state.selectedDrive || "C:\\";
    const cleanLetter = path.replace(/\\$/, "");
    activeTitle.textContent = "DRIVE " + cleanLetter;
    const isSys = cleanLetter.toUpperCase().startsWith("C:");
    if (activeSub) {
      if (drive && drive.is_removable) {
        activeSub.textContent = "USB STORAGE";
      } else if (isSys) {
        activeSub.textContent = "SYSTEM SSD";
      } else {
        activeSub.textContent = (drive && drive.label) ? drive.label.toUpperCase() : "DATA DRIVE";
      }
    }
  }

  function updateCapacityKPI() {
    const sel = state.drives.find((d) => d.path === state.selectedDrive) || state.drives[0];
    if (sel && els.kpiCapacityVal && els.kpiCapacitySub) {
      const total = sel.total_bytes || 0;
      const free = sel.free_bytes || 0;
      const used = Math.max(0, total - free);
      els.kpiCapacityVal.textContent = sel.path + " · " + fmtBytes(free) + " Free";
      els.kpiCapacitySub.textContent = fmtBytes(used) + " used of " + fmtBytes(total);
    }
    updateOculusActiveDrive(sel);
  }

  async function startDriveScan() {
    if (state.isScanning) return;
    state.isScanning = true;

    if (els.scanBtn) els.scanBtn.disabled = true;
    if (els.cancelBtn) els.cancelBtn.classList.remove("hidden");
    if (els.progressBar) {
      // Honest progress: a deep drive scan has no known total up front,
      // so the bar is indeterminate until the engine reports completion.
      // Files/bytes counters below still update from real events.
      els.progressBar.style.width = "";
      els.progressBar.classList.add("is-indeterminate");
    }
    if (els.phaseTicker) els.phaseTicker.textContent = "Scanning " + state.selectedDrive + " — inspecting large directories & caches…";

    const sensorStage = document.getElementById("sm-sensor-stage");
    const conduitStatus = document.getElementById("sm-conduit-status");
    if (sensorStage) {
      sensorStage.classList.remove("is-complete", "is-transferring", "is-verifying", "is-done");
      sensorStage.classList.add("is-scanning");
    }
    if (els.consumersIdle) els.consumersIdle.classList.add("hidden");
    if (els.consumersList) {
      els.consumersList.classList.remove("hidden");
      els.consumersList.innerHTML =
        '<div class="cure-shimmer-card"><div class="cure-shimmer-bar"></div></div>' +
        '<div class="cure-shimmer-card"><div class="cure-shimmer-bar short"></div></div>';
    }
    if (conduitStatus) conduitStatus.textContent = "SCANNING SECTORS · " + state.selectedDrive;
    const activeTitle = document.getElementById("sm-active-drive-title");
    const activeSub = document.getElementById("sm-active-drive-sub");
    if (activeTitle) activeTitle.textContent = "DRIVE " + state.selectedDrive.replace(/\\$/, "");
    if (activeSub) activeSub.textContent = "FORENSIC SCAN";

    // Live Telemetry & Optical Probe Elements
    const startTime = Date.now();
    let liveFilesSeen = 0;
    let liveBytesSeen = 0;
    let lastProgressAt = Date.now();
    let lastRootLabel = "";
    const timerText = document.getElementById("sm-timer-text");
    const timerDot = document.getElementById("sm-timer-dot");
    const countFiles = document.getElementById("sm-count-files");
    const countBytes = document.getElementById("sm-count-bytes");
    const scannerFilepath = document.getElementById("sm-scanner-filepath");

    if (timerDot) timerDot.classList.add("is-active");
    if (timerText) timerText.textContent = "TIME: 00:00";
    if (countFiles) countFiles.textContent = "0 files indexed";
    if (countBytes) countBytes.textContent = "0 MB processed";
    if (scannerFilepath) scannerFilepath.textContent = "PROBING SECTORS ON " + state.selectedDrive + "…";

    // High-resolution live elapsed seconds counter
    const timerInterval = setInterval(function () {
      if (!state.isScanning) {
        clearInterval(timerInterval);
        return;
      }
      const elapsedSec = Math.floor((Date.now() - startTime) / 1000);
      const m = String(Math.floor(elapsedSec / 60)).padStart(2, "0");
      const s = String(elapsedSec % 60).padStart(2, "0");
      if (timerText) timerText.textContent = "TIME: " + m + ":" + s;
    }, 250);

    // Listen to real-time progress events from the scan engine
    let unlistenProgress = null;
    if (window.__TAURI__ && window.__TAURI__.event && window.__TAURI__.event.listen) {
      try {
        unlistenProgress = await window.__TAURI__.event.listen("storage-progress", function (evt) {
          if (!state.isScanning) return;
          const p = evt.payload;
          if (!p) return;
          lastProgressAt = Date.now();
          if (p.root_label) lastRootLabel = p.root_label;
          if (p.current_path && scannerFilepath) {
            scannerFilepath.textContent = p.current_path;
            scannerFilepath.title = p.current_path;
          }
          if (p.files_seen !== undefined) {
            liveFilesSeen = p.files_seen;
            if (countFiles) countFiles.textContent = p.files_seen.toLocaleString() + " files indexed";
          }
          if (p.bytes_seen !== undefined) {
            liveBytesSeen = p.bytes_seen;
            if (countBytes) countBytes.textContent = fmtBytes(p.bytes_seen) + " processed";
          }
          if (p.phase && els.phaseTicker) {
            els.phaseTicker.textContent = p.phase + (p.root_label ? " (" + p.root_label + ")" : "");
          }
          // Deliberately no width change here: incrementing towards 92%
          // on every event made long deep scans look frozen at 92%.
        });
      } catch (err) {
        console.warn("Storage progress event listen error:", err);
      }
    }

    // No fallback fake-progress ticker: timers that force 40/70/90%
    // regardless of the engine made deep scans look stuck. The bar
    // stays indeterminate and the phase ticker only repeats what the
    // last real progress event reported.
    //
    // Heartbeat only (no fake numbers): some roots report nothing for
    // minutes while still being walked. If no event arrives for 8s, say
    // so honestly instead of leaving a frozen counter on screen.
    const heartbeatInterval = setInterval(function () {
      if (!state.isScanning) {
        clearInterval(heartbeatInterval);
        return;
      }
      const silentSec = Math.round((Date.now() - lastProgressAt) / 1000);
      if (silentSec >= 8 && els.phaseTicker) {
        els.phaseTicker.textContent =
          "Still scanning" +
          (lastRootLabel ? " (" + lastRootLabel + ")" : "") +
          " — no new files reported for " + silentSec + "s…";
      }
    }, 2000);

    let scan = null;
    try {
      const rootsToScan = state.customFolder ? [state.customFolder] : [state.selectedDrive];
      const isDeep = state.depthMode === "deep";
      if (els.phaseTicker && state.customFolder) {
        els.phaseTicker.textContent = "Measuring custom folder " + state.customFolder + "…";
      }
      scan = await invoke("storage_scan", {
        depth: state.depthMode,
        roots: rootsToScan,
        findDuplicates: isDeep,
        findAbandoned: isDeep,
      });
      state.lastScan = scan;
      if (els.progressBar) {
        els.progressBar.classList.remove("is-indeterminate");
        els.progressBar.style.width = "100%";
      }
      if (els.phaseTicker) {
        els.phaseTicker.textContent = scan && scan.coverage && scan.coverage.cancelled
          ? "Drive scan cancelled — showing partial measured totals."
          : "Scan complete — space consumers, hidden metrics, and leftovers updated.";
      }

      const elapsedSec = ((Date.now() - startTime) / 1000).toFixed(1);
      if (timerText) {
        timerText.textContent = scan && scan.coverage && scan.coverage.cancelled
          ? "CANCELLED AT " + elapsedSec + "s"
          : "COMPLETED IN " + elapsedSec + "s";
      }
      if (timerDot) timerDot.classList.remove("is-active");
      if (scannerFilepath) {
        const totalFiles = (scan && scan.coverage && scan.coverage.files_seen) || (scan.files && scan.files.length) || liveFilesSeen;
        scannerFilepath.textContent = "SCAN COMPLETE · " + (totalFiles ? totalFiles.toLocaleString() + " FILES INDEXED" : "ALL SECTORS CHECKED");
      }

      renderStorageCoverage(scan);
      renderHighestConsumers(scan);
      renderDuplicates(scan);
      await loadLeftovers(scan);
      await loadDrives(); // Refresh drive free space figures
      if (sensorStage) {
        sensorStage.classList.remove("is-scanning");
        sensorStage.classList.add("is-complete");
      }
      if (conduitStatus) conduitStatus.textContent = "SECTORS AUDITED · " + (state.customFolder || state.selectedDrive);
    } catch (err) {
      console.error("Storage scan error:", err);
      if (els.phaseTicker) els.phaseTicker.textContent = "Scan stopped: " + err;
      if (scannerFilepath) scannerFilepath.textContent = "SCAN ABORTED · " + err;
      // A failed/cancelled scan must not leave the scanning animation
      // or the indeterminate bar running forever.
      if (els.progressBar) {
        els.progressBar.classList.remove("is-indeterminate");
        els.progressBar.style.width = "0%";
      }
      const stageEl = document.getElementById("sm-sensor-stage");
      if (stageEl) stageEl.classList.remove("is-scanning", "is-transferring");
      const conduitEl = document.getElementById("sm-conduit-status");
      if (conduitEl) conduitEl.textContent = "SCAN STOPPED · " + (state.selectedDrive || "C:\\") + " · INCOMPLETE";
      if (els.cancelBtn) els.cancelBtn.disabled = false;
    } finally {
      state.isScanning = false;
      if (unlistenProgress) {
        unlistenProgress();
      }
      clearInterval(timerInterval);
      clearInterval(heartbeatInterval);
      if (sensorStage) sensorStage.classList.remove("is-scanning");
      if (els.scanBtn) els.scanBtn.disabled = false;
      if (els.cancelBtn) {
        els.cancelBtn.classList.add("hidden");
        els.cancelBtn.disabled = false;
      }
      if (timerDot) timerDot.classList.remove("is-active");
      const sel = state.drives.find((d) => d.path === state.selectedDrive);
      updateOculusActiveDrive(sel);
    }
  }

  function renderStorageCoverage(scan) {
    if (!els.coverageStrip) return;
    if (!scan || !scan.coverage) {
      els.coverageStrip.classList.add("hidden");
      return;
    }
    const cov = scan.coverage;
    const isCancelled = !!cov.cancelled;
    const isIncomplete =
      isCancelled ||
      (cov.completeness && !String(cov.completeness).toLowerCase().startsWith("complete")) ||
      (cov.permission_denied_dirs || 0) > 0 ||
      (cov.permission_denied_files || 0) > 0 ||
      (cov.locked_or_vanished || 0) > 0;

    els.coverageStrip.classList.remove("hidden");
    if (els.covBadge) {
      els.covBadge.classList.remove("is-complete", "is-incomplete");
      if (isCancelled) {
        els.covBadge.textContent = "CANCELLED · INCOMPLETE";
        els.covBadge.classList.add("is-incomplete");
      } else if (isIncomplete) {
        els.covBadge.textContent = "INCOMPLETE COVERAGE";
        els.covBadge.classList.add("is-incomplete");
      } else {
        els.covBadge.textContent = "MEASUREMENT COMPLETE";
        els.covBadge.classList.add("is-complete");
      }
    }

    if (els.covSummary) {
      const mode = cov.scan_engine_mode || "Parallel Walk";
      const filesTxt = (cov.files_seen || 0).toLocaleString() + " files";
      const dirsTxt = (cov.dirs_seen || 0).toLocaleString() + " dirs";
      const mftTxt = cov.mft_usn_entries ? " · NTFS MFT/USN: " + cov.mft_usn_entries.toLocaleString() + " records" : "";
      // Roots the quick-scan time budget never reached are recorded in
      // coverage.roots with a "not reached" reason. Name the count (and
      // the first few labels) so a missing big folder reads as skipped,
      // not as "small".
      const skippedRoots = (Array.isArray(cov.roots) ? cov.roots : []).filter(
        (r) => r && /not reached/i.test(r.reason || ""),
      );
      const skippedTxt = skippedRoots.length
        ? " · " + skippedRoots.length + " location(s) not reached (quick time budget): " +
          skippedRoots.slice(0, 4).map((r) => r.label || r.path).join(", ") +
          (skippedRoots.length > 4 ? " +more" : "") +
          " — run Deep scan for full numbers"
        : "";
      els.covSummary.textContent = `${mode} · ${filesTxt} across ${dirsTxt}${mftTxt}${skippedTxt}`;
    }

    if (els.covMeta) {
      const metaParts = [
        `${(cov.hidden_files_seen || 0).toLocaleString()} hidden`,
        `${(cov.system_files_seen || 0).toLocaleString()} system`,
        `${cov.permission_denied_dirs || 0} denied dirs`,
        `${cov.reparse_points_skipped || 0} junctions skipped`,
      ];
      els.covMeta.textContent = metaParts.join(" · ");
    }
  }

  function renderDuplicates(scan) {
    if (!els.dupesSection || !els.dupesList) return;
    if (!scan || state.depthMode !== "deep") {
      els.dupesSection.classList.add("hidden");
      return;
    }

    const sets = Array.isArray(scan.duplicates) ? scan.duplicates : [];
    const dupCov = scan.duplicate_coverage || {};
    els.dupesSection.classList.remove("hidden");
    els.dupesList.replaceChildren();

    if (els.dupesBadge) {
      els.dupesBadge.textContent = `${sets.length} verified set${sets.length === 1 ? "" : "s"}`;
    }
    if (els.dupesSubtitle) {
      const hashed = (dupCov.fully_hashed || 0).toLocaleString();
      const reclaim = fmtBytes(scan.duplicate_reclaimable_bytes || 0);
      els.dupesSubtitle.textContent = `${reclaim} reclaimable across ${hashed} SHA-256 verified files (reparse/oversize skipped safely)`;
    }

    if (sets.length === 0) {
      const empty = document.createElement("div");
      empty.className = "sm-leftovers-empty";
      empty.textContent = `No byte-identical duplicate files found among ${(dupCov.files_considered || 0).toLocaleString()} files considered.`;
      els.dupesList.appendChild(empty);
      return;
    }

    sets.slice(0, 20).forEach(function (set, idx) {
      const card = document.createElement("div");
      card.className = "sm-dupe-set-card";
      card.style.setProperty("--stagger-idx", String(Math.min(idx, 12)));

      const head = document.createElement("div");
      head.className = "sm-dupe-set-head";
      head.innerHTML = `
        <span class="sm-badge-type sm-badge-dupe">${fmtBytes(set.size_allocated)} × ${set.copies ? set.copies.length : 0} COPIES</span>
        <span class="sm-dupe-sha">SHA-256: <code>${(set.sha256 || "").slice(0, 16)}…</code></span>
        <span class="sm-dupe-reclaim">${fmtBytes(set.reclaimable_bytes || 0)} reclaimable</span>
      `;
      card.appendChild(head);

      const copiesWrap = document.createElement("div");
      copiesWrap.className = "sm-dupe-copies";
      (set.copies || []).forEach(function (c) {
        const cRow = document.createElement("div");
        cRow.className = "sm-dupe-copy-row";

        const badge = document.createElement("span");
        badge.className = c.is_kept_candidate ? "sm-copy-keep" : "sm-copy-extra";
        badge.textContent = c.is_kept_candidate ? "KEEP" : "COPY";

        const pathEl = document.createElement("span");
        pathEl.className = "sm-consumer-path";
        pathEl.textContent = c.path;
        pathEl.title = c.path;

        const revealBtn = document.createElement("button");
        revealBtn.type = "button";
        revealBtn.className = "sm-btn-reveal";
        revealBtn.textContent = "Reveal";
        revealBtn.addEventListener("click", function () {
          invoke("storage_reveal", { path: c.path }).catch(function () {});
        });

        cRow.append(badge, pathEl, revealBtn);
        copiesWrap.appendChild(cRow);
      });

      card.appendChild(copiesWrap);
      els.dupesList.appendChild(card);
    });
  }

  function renderHighestConsumers(scan) {
    if (!scan) return;

    function norm(p) {
      return (p || "").toLowerCase().replace(/\\/g, "/").replace(/\/+$/, "");
    }

    const rawFolders = (scan.large_folders && scan.large_folders.length)
      ? scan.large_folders
      : (scan.folders || []);

    const folders = rawFolders.filter(function (f) {
      const p = norm(f.path);
      return !(p === "c:" || p === "c:/" || p === "d:" || p === "d:/" || p.endsWith("/windows") || p.endsWith("/system32"));
    });

    const candidateFolders = folders.slice().sort(function (a, b) {
      const bSize = b.size_allocated || b.size_logical || 0;
      const aSize = a.size_allocated || a.size_logical || 0;
      if (bSize !== aSize) return bSize - aSize;
      return (a.path || "").length - (b.path || "").length;
    });

    const topLevelFolders = [];
    const topLevelNorms = [];

    candidateFolders.forEach(function (f) {
      const np = norm(f.path);
      if (!np) return;
      const isNested = topLevelNorms.some(function (top) {
        return np === top || np.startsWith(top + "/");
      });
      if (!isNested) {
        topLevelFolders.push(f);
        topLevelNorms.push(np);
      }
    });

    const candidateFiles = (scan.large_files && scan.large_files.length)
      ? scan.large_files
      : (scan.files || []);
    const topLevelFiles = [];

    candidateFiles.forEach(function (fi) {
      const np = norm(fi.path);
      if (!np) return;
      const isInsideFolder = topLevelNorms.some(function (top) {
        return np.startsWith(top + "/");
      });
      if (!isInsideFolder) {
        topLevelFiles.push(fi);
      }
    });

    const items = [];
    topLevelFolders.forEach(function (f) {
      items.push({
        isFolder: true,
        isHidden: isDotOrHiddenPath(f.path, false),
        incomplete: !!f.incomplete,
        id: f.id || f.path,
        path: f.path,
        name: f.name || f.path.split(/[\\/]/).pop(),
        bytes: f.size_allocated || f.size_logical || 0,
      });
    });

    topLevelFiles.forEach(function (fi) {
      items.push({
        isFolder: false,
        isHidden: isDotOrHiddenPath(fi.path, fi.is_hidden),
        id: fi.path,
        path: fi.path,
        name: fi.name || fi.path.split(/[\\/]/).pop(),
        bytes: fi.size_allocated || fi.size_logical || 0,
      });
    });

    items.sort(function (a, b) {
      return (b.bytes || 0) - (a.bytes || 0);
    });

    // Dedicated hidden pool (including hidden subfolders or large hidden files inside user folders)
    const hiddenPoolMap = new Map();
    rawFolders.forEach(function (f) {
      if (isDotOrHiddenPath(f.path, false)) {
        hiddenPoolMap.set(norm(f.path), {
          isFolder: true,
          isHidden: true,
          incomplete: !!f.incomplete,
          id: f.id || f.path,
          path: f.path,
          name: f.name || f.path.split(/[\\/]/).pop(),
          bytes: f.size_allocated || f.size_logical || 0,
        });
      }
    });
    (scan.files || []).forEach(function (fi) {
      if (isDotOrHiddenPath(fi.path, fi.is_hidden)) {
        const key = norm(fi.path);
        if (!hiddenPoolMap.has(key)) {
          hiddenPoolMap.set(key, {
            isFolder: false,
            isHidden: true,
            id: fi.path,
            path: fi.path,
            name: fi.name || fi.path.split(/[\\/]/).pop(),
            bytes: fi.size_allocated || fi.size_logical || 0,
          });
        }
      }
    });

    state.allConsumers = items.slice(0, 60);
    state.hiddenConsumers = Array.from(hiddenPoolMap.values())
      .sort(function (a, b) {
        return (b.bytes || 0) - (a.bytes || 0);
      })
      .slice(0, 45);

    applyConsumerFilter();
  }

  function applyConsumerFilter() {
    let list = state.allConsumers;
    if (state.activeFilter === "folders") {
      list = state.allConsumers.filter((it) => it.isFolder);
    } else if (state.activeFilter === "files") {
      list = state.allConsumers.filter((it) => !it.isFolder);
    } else if (state.activeFilter === "hidden") {
      list = state.hiddenConsumers;
    }

    state.consumers = list.slice(0, 45);

    if (els.consumersIdle) els.consumersIdle.classList.add("hidden");
    if (els.consumersList) els.consumersList.classList.remove("hidden");
    if (els.consumersList) els.consumersList.textContent = "";

    if (!state.consumers.length) {
      if (els.consumersBadge) els.consumersBadge.textContent = "0 items";
      updateConsumersKPI();
      const empty = document.createElement("div");
      empty.className = "sm-leftovers-empty";
      empty.textContent = state.activeFilter === "hidden"
        ? "No large hidden files or dot-folders detected in this scan."
        : "No large folders or files detected in " + (state.customFolder || state.selectedDrive);
      els.consumersList.appendChild(empty);
      return;
    }

    updateConsumersKPI();
    renderConsumerRows();
  }

  function renderConsumerRows() {
    const maxBytes = (state.consumers[0] && state.consumers[0].bytes) || 1;

    state.consumers.forEach(function (item, idx) {
      const row = document.createElement("div");
      row.className = "sm-consumer-item is-filter-enter";
      row.style.setProperty("--stagger-idx", String(Math.min(idx, 14)));

      const left = document.createElement("div");
      left.className = "sm-consumer-left";

      const badge = document.createElement("span");
      badge.className = "sm-badge-type " + (item.isFolder ? "sm-badge-folder" : "sm-badge-file");
      badge.textContent = item.isFolder ? "FOLDER" : "FILE";
      left.appendChild(badge);

      if (item.isHidden) {
        const hiddenBadge = document.createElement("span");
        hiddenBadge.className = "sm-badge-type sm-badge-hidden";
        hiddenBadge.textContent = "HIDDEN";
        left.appendChild(hiddenBadge);
      }

      if (item.incomplete) {
        const partialBadge = document.createElement("span");
        partialBadge.className = "sm-badge-type sm-badge-partial";
        partialBadge.textContent = "PARTIAL";
        partialBadge.title =
          "This size is a lower bound — the scan stopped early inside this folder, so the real size is larger.";
        left.appendChild(partialBadge);
      }

      const meta = document.createElement("div");
      meta.className = "sm-consumer-meta";

      const name = document.createElement("span");
      name.className = "sm-consumer-name";
      name.textContent = item.name;

      const path = document.createElement("span");
      path.className = "sm-consumer-path";
      path.textContent = item.path;
      path.title = item.path;

      meta.append(name, path);
      left.append(meta);

      const center = document.createElement("div");
      center.className = "sm-consumer-center";

      const track = document.createElement("div");
      track.className = "sm-consumer-bar-track";
      const fill = document.createElement("div");
      fill.className = "sm-consumer-bar-fill";
      const pct = Math.min(100, Math.max(4, (item.bytes / maxBytes) * 100));
      fill.style.setProperty("--bar-scale", (pct / 100).toFixed(4));
      track.appendChild(fill);

      const size = document.createElement("span");
      size.className = "sm-consumer-size";
      size.textContent = fmtBytes(item.bytes);

      center.append(track, size);

      const actions = document.createElement("div");
      actions.className = "sm-consumer-actions";

      const pLower = String(item.path || "").toLowerCase();
      const canRelocate =
        !!item.isFolder &&
        !pLower.includes("$recycle.bin") &&
        !pLower.startsWith("c:\\windows") &&
        !pLower.startsWith("c:\\program files");

      if (canRelocate) {
        const moveBtn = document.createElement("button");
        moveBtn.className = "sm-btn-move";
        moveBtn.type = "button";
        moveBtn.innerHTML = `
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <polyline points="13 17 18 12 13 7"></polyline>
            <polyline points="6 17 11 12 6 7"></polyline>
          </svg>
          <span>Move to Drive…</span>
        `;
        moveBtn.title = "Move this item to D: or another drive with directory junction";
        moveBtn.addEventListener("click", function () {
          if (window.CureMoveBot && window.CureMoveBot.start) {
            const key = item.path || item.id;
            const bytesMap = {};
            bytesMap[key] = item.bytes || 0;
            window.CureMoveBot.start([key], { bytesMap: bytesMap });
          }
        });
        actions.appendChild(moveBtn);
      }

      if (item.isFolder) {
        const deepBtn = document.createElement("button");
        deepBtn.className = "sm-btn-move sm-btn-deep";
        deepBtn.type = "button";
        deepBtn.innerHTML = `
          <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="7"></circle>
            <line x1="21" y1="21" x2="16.5" y2="16.5"></line>
          </svg>
          <span>Deep scan</span>
        `;
        deepBtn.title = "Run a deep scan of just this folder for its true size";
        deepBtn.addEventListener("click", function () {
          deepScanFolder(item.path);
        });
        actions.appendChild(deepBtn);
      }

      const delBtn = document.createElement("button");
      delBtn.className = "sm-btn-delete";
      delBtn.type = "button";
      delBtn.innerHTML = `
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polyline points="3 6 5 6 21 6"></polyline>
          <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
        </svg>
        <span>Delete</span>
      `;
      delBtn.title = "Safely move to Recycle Bin (with confirmation)";
      delBtn.addEventListener("click", function () {
        handleDeleteItem(item, row);
      });

      actions.append(delBtn);

      row.append(left, center, actions);
      els.consumersList.appendChild(row);
    });
  }

  function updateConsumersKPI() {
    let totalBytes = 0;
    state.consumers.forEach(function (c) {
      totalBytes += c.bytes || 0;
    });

    if (els.consumersBadge) {
      els.consumersBadge.textContent = state.consumers.length + " heavy items";
    }
    if (els.kpiConsumersVal) {
      els.kpiConsumersVal.textContent = fmtBytes(totalBytes);
    }
    if (els.kpiConsumersSub) {
      els.kpiConsumersSub.textContent = state.consumers.length + " heavy items found";
    }
  }

  // Deep-scan just this folder: quick catalogue numbers can be partial
  // (time-budgeted roots), so give the operator a one-click way to get
  // the true size of a single folder without a whole-drive deep scan.
  function deepScanFolder(path) {
    if (!path || state.isScanning) return;
    state.customFolder = path;
    if (els.customRootText) {
      els.customRootText.textContent = path;
      els.customRootText.title = path;
    }
    if (els.customRootChip) els.customRootChip.classList.remove("hidden");
    setDepthMode("deep");
    updateScanTargetButton();
    const optionsRow = document.getElementById("sm-options-row");
    if (optionsRow) optionsRow.scrollIntoView();
    startDriveScan();
  }

  // Delete uses an inline two-step confirm on the row itself (no native
  // window.confirm dialog) and its own status: while a delete runs the
  // sensor stage shows the cleaning state, never the move/transfer
  // animation left over from a previous relocation.
  function handleDeleteItem(item, rowEl) {
    const actionsEl = rowEl.querySelector(".sm-consumer-actions");
    if (!actionsEl || actionsEl.dataset.confirming === "1") return;
    const originalActions = actionsEl.innerHTML;
    actionsEl.dataset.confirming = "1";

    function restoreActions() {
      actionsEl.dataset.confirming = "";
      actionsEl.innerHTML = originalActions;
      const moveBtn = actionsEl.querySelector(".sm-btn-move");
      const delBtn = actionsEl.querySelector(".sm-btn-delete");
      if (moveBtn) {
        moveBtn.addEventListener("click", function () {
          if (window.CureMoveBot && window.CureMoveBot.start) {
            const key = item.path || item.id;
            const bytesMap = {};
            bytesMap[key] = item.bytes || 0;
            window.CureMoveBot.start([key], { bytesMap: bytesMap });
          }
        });
      }
      const deepBtn = actionsEl.querySelector(".sm-btn-deep");
      if (deepBtn) {
        deepBtn.addEventListener("click", function () {
          deepScanFolder(item.path);
        });
      }
      if (delBtn) {
        delBtn.addEventListener("click", function () {
          handleDeleteItem(item, rowEl);
        });
      }
    }

    const isToolchain = (
      item.name === ".codex" ||
      item.name === ".android" ||
      item.name === ".gradle" ||
      item.name === ".cargo" ||
      item.name === ".gemini" ||
      item.name === ".claude"
    );
    const confirmText = isToolchain
      ? "Free cache space for " + item.name + " (" + fmtBytes(item.bytes) + ")? Your workspace stays intact."
      : "Remove " + item.name + " (" + fmtBytes(item.bytes) + ")? This frees space on this drive.";

    actionsEl.innerHTML = "";
    const label = document.createElement("span");
    label.className = "sm-delete-confirm-label";
    label.textContent = confirmText;
    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "sm-btn-delete sm-btn-confirm-delete";
    confirmBtn.textContent = isToolchain ? "Free space" : "Remove";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.className = "sm-btn-cancel-delete";
    cancelBtn.textContent = "Cancel";
    actionsEl.append(label, confirmBtn, cancelBtn);
    confirmBtn.focus();

    cancelBtn.addEventListener("click", restoreActions);
    confirmBtn.addEventListener("click", function () {
      runDeleteItem(item, rowEl, actionsEl, restoreActions);
    });
  }

  async function runDeleteItem(item, rowEl, actionsEl, restoreActions) {
    actionsEl.innerHTML = `
      <span class="sm-cleaning-indicator">
        <span class="sm-timer-dot is-active"></span>
        Deleting ${item.name}…
      </span>
    `;
    const conduitStatus = document.getElementById("sm-conduit-status");
    const sensorStage = document.getElementById("sm-sensor-stage");
    if (sensorStage) {
      sensorStage.classList.remove("is-transferring", "is-verifying", "is-complete", "is-done", "is-scanning");
      sensorStage.classList.add("is-cleaning");
    }
    if (conduitStatus) {
      conduitStatus.textContent = "DELETING · " + item.name + " · FREEING " + fmtBytes(item.bytes);
    }

    try {
      await invoke("storage_remove_leftover", { path: item.path });
      if (sensorStage) {
        sensorStage.classList.remove("is-cleaning");
        sensorStage.classList.add("is-complete");
      }
      actionsEl.innerHTML = `<span class="sm-delete-done">✓ Space Freed</span>`;
      rowEl.style.transition = "all 0.4s ease";
      rowEl.style.background = "rgba(16, 185, 129, 0.12)";
      rowEl.style.borderColor = "rgba(16, 185, 129, 0.35)";

      setTimeout(function () {
        rowEl.style.opacity = "0";
        rowEl.style.transform = "translateX(50px)";
        setTimeout(function () {
          rowEl.remove();
          state.consumers = state.consumers.filter(function (c) {
            return c.path !== item.path;
          });
          updateConsumersKPI();
          loadDrives(); // Update drive free space
          if (conduitStatus) {
            conduitStatus.textContent = "SECTORS AUDITED · " + (state.selectedDrive || "C:\\");
          }
        }, 400);
      }, 500);
    } catch (err) {
      restoreActions();
      if (sensorStage) sensorStage.classList.remove("is-cleaning");
      if (conduitStatus) {
        conduitStatus.textContent = "SECTORS AUDITED · " + (state.selectedDrive || "C:\\");
      }
      const isLock = String(err).includes("32") || String(err).toLowerCase().includes("in use") || String(err).toLowerCase().includes("locked");
      const noticeMsg = isLock
        ? "Notice: Some files in " + item.name + " are currently locked by an active process. Close active tools/IDEs to release locks."
        : "Delete notice: " + err;
      if (els.phaseTicker) {
        els.phaseTicker.textContent = noticeMsg;
        els.phaseTicker.style.color = "#f43f5e";
        setTimeout(() => {
          if (els.phaseTicker.textContent === noticeMsg) {
            els.phaseTicker.style.color = "";
            els.phaseTicker.textContent = "SECTORS AUDITED · " + (state.selectedDrive || "C:\\");
          }
        }, 5000);
      } else {
        console.warn(noticeMsg);
      }
    }
  }

  async function loadLeftovers(scan) {
    if (!els.leftoversList) return;
    let list = (scan && scan.abandoned) || [];

    if (!list.length) {
      try {
        const res = await invoke("list_uninstalled_leftovers");
        list = res || [];
      } catch (e) {
        console.warn("Could not list uninstalled leftovers:", e);
      }
    }

    state.leftovers = list;
    renderLeftovers();
  }

  function renderLeftovers() {
    if (!els.leftoversList) return;
    els.leftoversList.textContent = "";

    // Update KPI
    let totalLeftoverBytes = 0;
    state.leftovers.forEach(function (lo) {
      totalLeftoverBytes += lo.size_allocated || lo.size_bytes || 0;
    });

    if (els.kpiLeftoversVal) {
      els.kpiLeftoversVal.textContent = state.leftovers.length + " folders";
    }
    if (els.kpiLeftoversSub) {
      els.kpiLeftoversSub.textContent = fmtBytes(totalLeftoverBytes) + " reclaimable";
    }

    if (!state.leftovers.length) {
      const empty = document.createElement("div");
      empty.className = "sm-leftovers-empty";
      empty.textContent = "No uninstalled app leftovers detected on this PC. System is clean!";
      els.leftoversList.appendChild(empty);
      return;
    }

    state.leftovers.forEach(function (lo) {
      const card = document.createElement("div");
      card.className = "sm-leftover-item";

      const left = document.createElement("div");
      left.className = "sm-leftover-left";

      const titleRow = document.createElement("div");
      titleRow.className = "sm-leftover-title-row";

      const name = document.createElement("span");
      name.className = "sm-leftover-name";
      name.textContent = lo.app_name || lo.name || "Uninstalled App Leftover";

      const pill = document.createElement("span");
      pill.className = "sm-badge-ghost-pill";
      pill.textContent = "GHOST LEFTOVER";

      titleRow.append(name, pill);

      const path = document.createElement("span");
      path.className = "sm-leftover-path";
      path.textContent = lo.path;
      path.title = lo.path;

      left.append(titleRow, path);

      const right = document.createElement("div");
      right.className = "sm-leftover-right";

      const size = document.createElement("span");
      size.className = "sm-leftover-size";
      size.textContent = fmtBytes(lo.size_allocated || lo.size_bytes);

      const removeBtn = document.createElement("button");
      removeBtn.className = "sm-btn-remove-leftover";
      removeBtn.type = "button";
      removeBtn.innerHTML = `
        <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polyline points="3 6 5 6 21 6"></polyline>
          <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path>
        </svg>
        <span>Remove Leftover</span>
      `;
      removeBtn.title = "Safely move leftover folder to Recycle Bin";
      removeBtn.addEventListener("click", function () {
        handleRemoveLeftover(lo, card);
      });

      right.append(size, removeBtn);
      card.append(left, right);
      els.leftoversList.appendChild(card);
    });
  }

  // Two-step inline confirm on the button itself; second click removes.
  // Errors surface in the phase ticker instead of a native alert.
  async function handleRemoveLeftover(lo, cardEl) {
    const delBtn = cardEl.querySelector(".sm-btn-remove-leftover");
    if (!delBtn) return;
    if (delBtn.dataset.armed !== "1") {
      delBtn.dataset.armed = "1";
      delBtn.textContent = "Confirm remove?";
      delBtn.title = "Path: " + lo.path + " — click again to remove, or wait to cancel";
      setTimeout(function () {
        if (delBtn.isConnected && delBtn.dataset.armed === "1") {
          delBtn.dataset.armed = "";
          delBtn.textContent = "Remove Leftover";
        }
      }, 4000);
      return;
    }
    delBtn.dataset.armed = "";
    delBtn.disabled = true;
    delBtn.textContent = "Removing…";

    try {
      await invoke("storage_remove_leftover", { path: lo.path });
      cardEl.style.transition = "all 0.35s ease";
      cardEl.style.opacity = "0";
      cardEl.style.transform = "translateX(40px)";
      setTimeout(function () {
        cardEl.remove();
        state.leftovers = state.leftovers.filter(function (l) {
          return l.path !== lo.path;
        });
        renderLeftovers();
        loadDrives();
      }, 350);
    } catch (err) {
      delBtn.disabled = false;
      delBtn.textContent = "Remove Leftover";
      if (els.phaseTicker) {
        els.phaseTicker.textContent = "Could not remove leftover: " + err;
        els.phaseTicker.style.color = "#f43f5e";
        setTimeout(() => {
          els.phaseTicker.style.color = "";
        }, 5000);
      } else {
        console.warn("Could not remove leftover: " + err);
      }
    }
  }

  async function handleDropTestLeftover() {
    try {
      if (els.dropTestLeftover) els.dropTestLeftover.disabled = true;
      const createdPath = await invoke("drop_test_leftover");
      if (els.phaseTicker) {
        els.phaseTicker.textContent = "Test leftover created: " + createdPath + " (2 MB dummy cache)";
      }
      await loadLeftovers(null);
    } catch (err) {
      if (els.phaseTicker) {
        els.phaseTicker.textContent = "Failed to drop test leftover: " + err;
      } else {
        console.warn("Failed to drop test leftover: " + err);
      }
    } finally {
      if (els.dropTestLeftover) els.dropTestLeftover.disabled = false;
    }
  }

    async function loadMftGeometry(drive) {
    try {
      const geom = await invoke("query_mft_geometry", { drive: drive || "C:" });
      const oculusTele = document.querySelector(".sm-oculus-telemetry");
      if (oculusTele && geom) {
        const lcn = geom.mft_start_lcn ? "MFT LCN " + geom.mft_start_lcn : "DIRECT NTFS MFT";
        oculusTele.innerHTML = `<span class="sm-oculus-mode" style="font-size:10px; color:#38bdf8; font-weight:700;">${lcn} · ${geom.bytes_per_cluster}B CLUSTERS</span>`;
      }
    } catch (_) {}
  }

function wire() {
    cacheEls();
    setDepthMode(state.depthMode);
    loadDrives();

    if (window.CureCat && els.catComp) {
      window.CureCat.render(els.catComp, "idle");
    }

    if (els.modeQuick) {
      els.modeQuick.addEventListener("click", () => setDepthMode("quick"));
    }
    if (els.modeDeep) {
      els.modeDeep.addEventListener("click", () => setDepthMode("deep"));
    }

    if (els.pickFolderBtn) {
      els.pickFolderBtn.addEventListener("click", async () => {
        try {
          const picked = await invoke("pick_scan_folder", {
            initialDir: state.customFolder || state.selectedDrive || null,
          });
          if (picked && String(picked).trim()) {
            state.customFolder = String(picked).trim();
            if (els.customRootText) {
              els.customRootText.textContent = state.customFolder;
              els.customRootText.title = state.customFolder;
            }
            if (els.customRootChip) els.customRootChip.classList.remove("hidden");
            updateScanTargetButton();
            if (els.phaseTicker) {
              els.phaseTicker.textContent = "Custom target set: " + state.customFolder;
            }
          }
        } catch (err) {
          if (els.phaseTicker) els.phaseTicker.textContent = "Folder picker cancelled: " + err;
        }
      });
    }

    if (els.customRootClear) {
      els.customRootClear.addEventListener("click", () => {
        state.customFolder = "";
        if (els.customRootChip) els.customRootChip.classList.add("hidden");
        updateScanTargetButton();
      });
    }

    if (els.filterBar) {
      els.filterBar.querySelectorAll(".sm-filter-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const key = btn.getAttribute("data-sm-filter") || "all";
          state.activeFilter = key;
          els.filterBar.querySelectorAll(".sm-filter-btn").forEach((b) => {
            b.classList.toggle("is-active", b === btn);
          });
          if (state.lastScan) applyConsumerFilter();
        });
      });
    }

    if (els.cancelBtn) {
      els.cancelBtn.addEventListener("click", async () => {
        els.cancelBtn.disabled = true;
        if (els.phaseTicker) els.phaseTicker.textContent = "Cancelling storage scan cleanly…";
        try {
          await invoke("storage_cancel");
        } catch (err) {
          console.warn("Cancel storage scan error:", err);
        }
      });
    }

    if (els.scanBtn) {
      els.scanBtn.addEventListener("click", startDriveScan);
    }

    if (els.dropTestLeftover) {
      els.dropTestLeftover.addEventListener("click", handleDropTestLeftover);
    }

    if (els.rescanLeftovers) {
      els.rescanLeftovers.addEventListener("click", function () {
        loadLeftovers(null);
      });
    }

    // Initial check for uninstalled leftovers
    loadLeftovers(null);
  }

  window.CureStorageClean = {
    init: wire,
    startDriveScan: startDriveScan,
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire);
  } else {
    wire();
  }
})();
