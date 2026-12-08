/**
 * Cyber-Cat Companion Controller
 * Geometric vector Cyber-Cat SVG with fluid GPU-composited reactive states:
 * 1. idle: calm breathing, ear twitch, blink, subtle visor glow pulse
 * 2. scanning: active visor laser sweep, alert ears, energy ring synced with progress
 * 3. threat-found: sharp alert posture + red/amber aura pulse + (!) badge
 * 4. deleting: paw swat knocking threat into vortex / Quarantine Vault
 * 5. clean: emerald defense shield pulse
 */
(function () {
  "use strict";

  const CAT_SVG = `
    <svg class="cyber-cat cat-idle" viewBox="0 0 96 74" width="100%" height="100%" fill="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <filter id="catGlow" x="-30%" y="-30%" width="160%" height="160%">
          <feGaussianBlur stdDeviation="1.5" result="blur" />
          <feComposite in="SourceGraphic" in2="blur" operator="over" />
        </filter>
        <linearGradient id="shieldGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#10b981" stop-opacity="0.38" />
          <stop offset="100%" stop-color="#047857" stop-opacity="0.12" />
        </linearGradient>
        <linearGradient id="catVisorGrad" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.08" />
          <stop offset="50%" stop-color="#00f0ff" stop-opacity="0.48" />
          <stop offset="100%" stop-color="#38bdf8" stop-opacity="0.08" />
        </linearGradient>
        <clipPath id="catVisorClip">
          <rect x="42" y="15" width="22" height="8" rx="3.5" />
        </clipPath>
      </defs>

      <!-- Telemetry / Alert Energy Ring (GPU scale + opacity) -->
      <circle class="cat-energy-ring" cx="48" cy="36" r="30" stroke="#38bdf8" stroke-width="1.3" stroke-dasharray="5 5" opacity="0.22" />
      <circle class="cat-threat-aura" cx="48" cy="36" r="28" stroke="#f43f5e" stroke-width="1.6" opacity="0" />

      <!-- Emerald Defense Shield (Left) -->
      <g class="cat-shield">
        <path class="cat-shield-body" d="M10 27 C10 39, 19 47, 19 47 C19 47, 28 39, 28 27 L28 18 L19 15 L10 18 Z" fill="url(#shieldGrad)" stroke="#10b981" stroke-width="1.5" stroke-linejoin="round" />
        <path d="M19 22 L19 40 M14 29 L24 29" stroke="#34d399" stroke-width="1.2" stroke-linecap="round" opacity="0.8" />
      </g>

      <!-- Tail -->
      <g class="cat-tail-group">
        <path class="cat-tail" d="M18 49 C12 43, 6 30, 12 22 C15 18, 20 21, 19 26 C17 32, 20 41, 23 49 Z" fill="#0f172a" stroke="#38bdf8" stroke-width="1.4" stroke-linecap="round" />
      </g>

      <!-- Torso / Body (subtle idle breathing) -->
      <g class="cat-torso-group">
        <path class="cat-body" d="M22 49 C22 37, 32 31, 44 31 C53 31, 60 37, 61 49 C61 55, 55 57, 44 57 C30 57, 22 55, 22 49 Z" fill="#090d16" stroke="#334155" stroke-width="1.5" />

        <!-- Cyber Collar / Telemetry Node -->
        <path class="cat-collar" d="M41 36 C48 36, 54 39, 58 44" stroke="#818cf8" stroke-width="1.6" stroke-linecap="round" />
        <circle class="cat-collar-node" cx="49" cy="40" r="1.9" fill="#22d3ee" filter="url(#catGlow)" />

        <!-- Head & Visor Group -->
        <g class="cat-head-group">
          <path class="cat-head" d="M42 21 C42 13, 47 12, 53 12 C59 12, 64 13, 64 21 C65 28, 62 31, 53 31 C43 31, 41 28, 42 21 Z" fill="#090d16" stroke="#334155" stroke-width="1.5" />
          <!-- Ears -->
          <g class="cat-ear-l-wrap">
            <path class="cat-ear-l" d="M43 15 L38 5 L48 11 Z" fill="#0f172a" stroke="#38bdf8" stroke-width="1.4" stroke-linejoin="round" />
            <path class="cat-ear-l-inner" d="M42.5 13 L39.5 7 L46 10 Z" fill="#818cf8" opacity="0.9" />
          </g>
          <g class="cat-ear-r-wrap">
            <path class="cat-ear-r" d="M57 11 L67 5 L62 15 Z" fill="#0f172a" stroke="#38bdf8" stroke-width="1.4" stroke-linejoin="round" />
            <path class="cat-ear-r-inner" d="M59 10 L65.5 7 L62.5 13 Z" fill="#818cf8" opacity="0.9" />
          </g>

          <!-- Glowing Cyber Eyes -->
          <g class="cat-eyes">
            <ellipse class="cat-eye cat-eye-l" cx="48" cy="19.5" rx="2.3" ry="2.5" fill="#00f0ff" filter="url(#catGlow)" />
            <ellipse class="cat-eye cat-eye-r" cx="58" cy="19.5" rx="2.3" ry="2.5" fill="#00f0ff" filter="url(#catGlow)" />
            <circle class="cat-pupil-l" cx="48" cy="19.5" r="0.9" fill="#ffffff" />
            <circle class="cat-pupil-r" cx="58" cy="19.5" r="0.9" fill="#ffffff" />
          </g>

          <!-- Cyber Visor Glass & Laser Scan Bar -->
          <g class="cat-visor-group" clip-path="url(#catVisorClip)">
            <rect class="cat-visor-glass" x="42" y="15" width="22" height="8" rx="3.5" fill="url(#catVisorGrad)" opacity="0.35" />
            <rect class="cat-visor-sweep" x="42" y="15" width="7" height="8" fill="#00f0ff" opacity="0.7" />
          </g>
          <rect class="cat-visor-frame" x="42" y="15" width="22" height="8" rx="3.5" stroke="#38bdf8" stroke-width="0.9" opacity="0.55" />

          <!-- Whiskers -->
          <path class="cat-whiskers" d="M37 22 L29 20 M37 24 L30 26 M68 22 L76 20 M68 24 L75 26" stroke="#38bdf8" stroke-width="0.95" opacity="0.7" stroke-linecap="round" />
        </g>

        <!-- Paws -->
        <g class="cat-paw-group">
          <ellipse class="cat-paw-back" cx="35" cy="55" rx="4.5" ry="3.2" fill="#1e293b" stroke="#38bdf8" stroke-width="1" />
          <ellipse class="cat-paw-front" cx="53" cy="55" rx="5" ry="3.5" fill="#1e293b" stroke="#00f0ff" stroke-width="1.3" />
        </g>
      </g>

      <!-- Threat Alert Badge (!) -->
      <g class="cat-alert-badge">
        <circle cx="71" cy="10" r="7.5" fill="#f43f5e" stroke="#ffe4e6" stroke-width="1.2" filter="url(#catGlow)" />
        <text x="71" y="13.5" font-family="system-ui, -apple-system, sans-serif" font-size="10" font-weight="900" fill="#ffffff" text-anchor="middle">!</text>
      </g>

      <!-- Red Malicious File Cube (Target for Paw Swat) -->
      <g class="cat-virus-cube">
        <rect x="60" y="43" width="12" height="12" rx="2.5" fill="#ef4444" stroke="#fecaca" stroke-width="1.4" filter="url(#catGlow)" />
        <path d="M63 49 L69 49 M66 46 L66 52" stroke="#ffffff" stroke-width="1.2" stroke-linecap="round" />
      </g>

      <!-- Spinning Vault Vortex -->
      <g class="cat-vortex">
        <circle cx="80" cy="51" r="8.5" stroke="#f43f5e" stroke-width="1.6" stroke-dasharray="5,4" fill="none" opacity="0.82" />
      </g>
    </svg>
  `;

  function getSvg(target) {
    if (!target) return null;
    return target.classList && target.classList.contains("cyber-cat")
      ? target
      : target.querySelector
      ? target.querySelector(".cyber-cat")
      : null;
  }

  function render(container, state) {
    if (!container) return null;
    let wrapper = container.querySelector(".cyber-cat-wrapper");
    if (!wrapper) {
      wrapper = document.createElement("div");
      wrapper.className = "cyber-cat-wrapper";
      wrapper.innerHTML = CAT_SVG.trim();
      container.appendChild(wrapper);
    }
    setState(wrapper, state || "idle");
    return wrapper;
  }

  function setState(target, state) {
    const cat = getSvg(target);
    if (!cat) return;
    cat.classList.remove(
      "cat-idle",
      "cat-scanning",
      "cat-threat-found",
      "cat-deleting",
      "cat-clean",
      "cat-moving"
    );
    cat.classList.add("cat-" + (state || "idle"));
  }

  function setScanProgress(target, percent) {
    const cat = getSvg(target);
    if (!cat) return;
    const clamped = Math.max(0, Math.min(100, Number(percent) || 0));
    const sweepDur = Math.max(0.55, 1.35 - (clamped / 100) * 0.75).toFixed(2) + "s";
    cat.style.setProperty("--cat-sweep-dur", sweepDur);
  }

  function swat(target, nextStateOrCallback, maybeCallback) {
    let nextState = "threat-found";
    let callback = maybeCallback;
    if (typeof nextStateOrCallback === "function") {
      callback = nextStateOrCallback;
    } else if (typeof nextStateOrCallback === "string" && nextStateOrCallback) {
      nextState = nextStateOrCallback;
    }
    if (!target) {
      if (callback) callback();
      return;
    }
    setState(target, "deleting");
    setTimeout(function () {
      setState(target, nextState);
      if (callback) callback();
    }, 650);
  }

  window.CureCat = {
    render: render,
    setState: setState,
    setScanProgress: setScanProgress,
    swat: swat,
    CAT_SVG: CAT_SVG,
  };
})();
