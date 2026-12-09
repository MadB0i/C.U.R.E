"""Verify 3-tab UI views, Cyber-Cat states, Neural Cortex states, and scanner honesty.

Starts an ephemeral 127.0.0.1 HTTP server over gui/dist/index.dev.html (mocked
Tauri bridge) so stylesheets and scripts load without file:// CORS issues.
"""
from __future__ import annotations

from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = ROOT / "gui" / "dist"


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, max-age=0")
        super().end_headers()


def start_ephemeral_server() -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        partial(QuietHandler, directory=str(DIST_DIR)),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/index.dev.html"
    return server, url


def verify_views(page) -> None:
    """Verify all 3 primary tabs switch cleanly and show expected controls."""
    # Tab 1: Virus Rescue (default)
    expect(page.locator("#scan-view")).to_be_visible()
    expect(page.locator("#nav-scan")).to_have_attribute("aria-current", "true")
    assert page.text_content("#scan-view .headline").strip() == "Virus Rescue"
    expect(page.locator("#xray-start-btn")).to_be_visible()
    expect(page.locator("#vr-neural-core")).to_be_visible()
    expect(page.locator("#vr-cat-companion .cyber-cat")).to_be_visible()

    # Tab 2: AI Agents
    page.locator("#nav-agents").click()
    expect(page.locator("#view-agents")).to_be_visible()
    expect(page.locator("#scan-view")).to_be_hidden()
    expect(page.locator("#nav-agents")).to_have_attribute("aria-current", "true")
    assert page.text_content("#view-agents .headline").strip() == "AI Agent & Bot Scanner"
    expect(page.locator("#ar-oculus-core")).to_be_visible()
    expect(page.locator("#ar-scan-now")).to_be_visible()
    page.locator("#ar-scan-now").click()
    expect(page.locator("#ar-scan-now")).to_be_enabled(timeout=15000)

    # Tab 3: Storage & Move
    page.locator("#nav-cleanup").click()
    expect(page.locator("#cleanup-view")).to_be_visible()
    expect(page.locator("#view-agents")).to_be_hidden()
    expect(page.locator("#nav-cleanup")).to_have_attribute("aria-current", "true")
    assert page.text_content("#cleanup-view .headline").strip() == "Storage & Move"
    expect(page.locator("#sm-oculus-core")).to_be_visible()
    expect(page.locator("#sm-drives-grid")).to_be_visible()
    expect(page.locator("#sm-scan-now")).to_be_visible()

    # Return to Tab 1
    page.locator("#nav-scan").click()
    expect(page.locator("#scan-view")).to_be_visible()
    expect(page.locator("#cleanup-view")).to_be_hidden()
    expect(page.locator("#nav-scan")).to_have_attribute("aria-current", "true")
    print("All 3 current views (#scan-view, #view-agents, #cleanup-view) verified.")


def verify_cyber_cat_states(page) -> None:
    """Verify Cyber-Cat SVG state transitions and legacy mascot absence."""
    legacy_nodes = page.evaluate(
        "() => document.querySelectorAll('.lm-visor-glass, .luma-stage, .luma-svg').length"
    )
    assert legacy_nodes == 0, f"Unexpected legacy mascot nodes: {legacy_nodes}"
    assert page.evaluate("() => typeof window.CureCompanion === 'undefined'")
    assert page.evaluate("() => typeof window.luma === 'undefined'")

    for state in ("idle", "scanning", "threat-found", "deleting", "clean"):
        cat_classes = page.evaluate(
            """(st) => {
                const host = document.getElementById('vr-cat-companion');
                window.CureCat.setState(host, st);
                if (st === 'scanning') window.CureCat.setScanProgress(host, 60);
                return [...host.querySelector('.cyber-cat').classList];
            }""",
            state,
        )
        expected = f"cat-{state}"
        assert expected in cat_classes, f"Missing {expected} in {cat_classes}"

    # Reset back to idle
    page.evaluate(
        "() => window.CureCat.setState(document.getElementById('vr-cat-companion'), 'idle')"
    )
    print("Cyber-Cat states (idle, scanning, threat-found, deleting, clean) verified.")


def verify_neural_cortex_and_scanner_states(page) -> None:
    """Verify Neural Cortex states and honest Virus Rescue coverage outcomes."""
    # Idle state
    idle_info = page.evaluate("""() => ({
        classes: [...document.getElementById('vr-neural-core').classList],
        status: document.getElementById('neural-status-text').textContent.trim(),
        cat: [...document.querySelector('#vr-cat-companion .cyber-cat').classList],
    })""")
    assert idle_info["status"] == "NEURAL CORTEX: ONLINE", idle_info
    assert "cat-idle" in idle_info["cat"], idle_info

    # Scanning state (triggers choreography -> wait for stage 4 verified)
    page.evaluate("() => window.CureVirusRescueClean.startScan()")
    scan_info = page.evaluate("""() => ({
        classes: [...document.getElementById('vr-neural-core').classList],
        status: document.getElementById('neural-status-text').textContent.trim(),
        cat: [...document.querySelector('#vr-cat-companion .cyber-cat').classList],
    })""")
    assert "is-scanning" in scan_info["classes"], scan_info
    assert scan_info["status"] == "SYNAPTIC PROBE: ACTIVE", scan_info
    assert "cat-scanning" in scan_info["cat"], scan_info
    # Honest progress: starting the UI alone must NOT verify any stage.
    # Stages advance only on real backend pipeline events, and the bar
    # stays indeterminate (no fake %) until a real summary arrives.
    # (Previously this waited for a 1.85s fake-timer choreography that
    # marked every stage verified regardless of the actual scan.)
    honest_info = page.evaluate("""() => ({
        stage4: [...document.getElementById('vr-stage-4').classList],
        barCls: [...document.getElementById('vr-progress-bar').classList],
        barW: document.getElementById('vr-progress-bar').style.width,
    })""")
    assert "is-verified" not in honest_info["stage4"], honest_info
    assert "is-indeterminate" in honest_info["barCls"], honest_info
    assert honest_info["barW"] in ("", "0%"), honest_info

    # State A: Incomplete coverage with 0 findings -> MUST NOT claim clean
    state_a = page.evaluate("""() => {
        window.CureVirusRescueClean.onScanDone({
            total: 100,
            files_scanned: 45,
            source_states: [
                { area: 'Registry autoruns', state: 'Checked' },
                { area: 'Scheduled tasks', state: { Partial: { skipped: 2 } } },
            ],
            suspicious_for_review: [],
            process_findings: [],
        });
        const core = document.getElementById('vr-neural-core');
        return {
            title: document.getElementById('vr-clean-title').textContent.trim(),
            badge: document.getElementById('vr-coverage-badge').textContent.trim(),
            badgeCls: [...document.getElementById('vr-coverage-badge').classList],
            coreCls: [...core.classList],
            status: document.getElementById('neural-status-text').textContent.trim(),
        };
    }""")
    assert state_a["title"] == "No Threats Found in Checked Areas (INCOMPLETE)", state_a
    assert "is-incomplete" in state_a["badgeCls"], state_a
    assert "is-clean" not in state_a["coreCls"], state_a
    assert state_a["status"] == "NEURAL CORTEX: ONLINE", state_a

    # State B: Complete coverage with 0 findings -> Clean + Neural Shield Verified
    state_b = page.evaluate("""() => {
        window.CureVirusRescueClean.onScanDone({
            total: 150,
            files_scanned: 120,
            source_states: [
                { area: 'Registry autoruns', state: 'Checked' },
                { area: 'Scheduled tasks', state: 'Checked' },
            ],
            suspicious_for_review: [],
            process_findings: [],
        });
        return {
            title: document.getElementById('vr-clean-title').textContent.trim(),
            badge: document.getElementById('vr-coverage-badge').textContent.trim(),
            badgeCls: [...document.getElementById('vr-coverage-badge').classList],
            coreCls: [...document.getElementById('vr-neural-core').classList],
            status: document.getElementById('neural-status-text').textContent.trim(),
            catCls: [...document.querySelector('#vr-cat-companion .cyber-cat').classList],
        };
    }""")
    assert state_b["title"] == "System Clean — No Hidden Threats Found", state_b
    assert "is-complete" in state_b["badgeCls"], state_b
    assert "is-clean" in state_b["coreCls"], state_b
    assert state_b["status"] == "NEURAL SHIELD: VERIFIED CLEAN", state_b
    assert "cat-clean" in state_b["catCls"], state_b

    # State C: Incomplete coverage with findings -> Threat Found + Incomplete badge
    state_c = page.evaluate("""() => {
        window.CureVirusRescueClean.onScanDone({
            total: 120,
            files_scanned: 80,
            source_states: [
                { area: 'Registry autoruns', state: 'Checked' },
                { area: 'Scheduled tasks', state: 'AccessDenied' },
            ],
            suspicious_for_review: [
                {
                    entry: {
                        id: 't-1',
                        name: 'TestDropper.ps1',
                        source: 'StartupFolder',
                        command: 'powershell -enc SQBFAFgA',
                        location: 'Startup',
                    },
                    score: 95,
                    risk: 'HighRisk',
                    evidence: [{ level: 'Observed', detail: 'Captured cradle: powershell -enc SQBFAFgA' }],
                },
            ],
            process_findings: [],
        });
        return {
            findings: document.getElementById('xray-findings').textContent.trim(),
            threatsHidden: document.getElementById('vr-threats-container').classList.contains('hidden'),
            badgeCls: [...document.getElementById('vr-coverage-badge').classList],
            coreCls: [...document.getElementById('vr-neural-core').classList],
            status: document.getElementById('neural-status-text').textContent.trim(),
            catCls: [...document.querySelector('#vr-cat-companion .cyber-cat').classList],
        };
    }""")
    assert state_c["findings"] == "1" and not state_c["threatsHidden"], state_c
    assert "is-incomplete" in state_c["badgeCls"], state_c
    assert "is-threat" in state_c["coreCls"], state_c
    assert state_c["status"] == "ANOMALY ISOLATED: THREAT CAUGHT", state_c
    assert "cat-threat-found" in state_c["catCls"], state_c

    # State D: Complete coverage with 2 findings
    state_d = page.evaluate("""() => {
        window.CureVirusRescueClean.onScanDone({
            total: 140,
            files_scanned: 90,
            source_states: [
                { area: 'Registry autoruns', state: 'Checked' },
                { area: 'Scheduled tasks', state: 'Checked' },
            ],
            suspicious_for_review: [
                {
                    entry: { id: 't-1', name: 'DropperA.ps1', source: 'StartupFolder', command: 'powershell -w hidden', location: 'Startup' },
                    score: 92,
                    risk: 'HighRisk',
                    evidence: [{ level: 'Observed', detail: 'Hidden PowerShell execution' }],
                },
                {
                    entry: { id: 't-2', name: 'DropperB.bat', source: 'FileHeuristic', command: 'C:\\Temp\\DropperB.bat', location: 'C:\\Temp' },
                    score: 88,
                    risk: 'HighRisk',
                    evidence: [{ level: 'Observed', detail: 'Suspicious batch dropper' }],
                },
            ],
            process_findings: [],
        });
        return {
            findings: document.getElementById('xray-findings').textContent.trim(),
            badgeCls: [...document.getElementById('vr-coverage-badge').classList],
            coreCls: [...document.getElementById('vr-neural-core').classList],
        };
    }""")
    assert state_d["findings"] == "2", state_d
    assert "is-complete" in state_d["badgeCls"], state_d
    assert "is-threat" in state_d["coreCls"], state_d

    # State E: Collection failed
    state_e = page.evaluate("""() => {
        window.CureVirusRescueClean.onScanDone(null, 'Simulated collection failure');
        return {
            title: document.getElementById('vr-clean-title').textContent.trim(),
            collector: document.getElementById('vr-ticker-collector').textContent.trim(),
            coreCls: [...document.getElementById('vr-neural-core').classList],
            catCls: [...document.querySelector('#vr-cat-companion .cyber-cat').classList],
        };
    }""")
    assert state_e["title"] == "Scan Incomplete — Collection Failed", state_e
    assert state_e["collector"] == "[SCAN FAILED]", state_e
    assert "is-clean" not in state_e["coreCls"] and "is-threat" not in state_e["coreCls"], state_e
    assert "cat-idle" in state_e["catCls"], state_e
    print("Neural Cortex states & all 5 Virus Rescue scanner states verified.")


def main() -> int:
    server, url = start_ephemeral_server()
    errors: list[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()
            page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
            page.on(
                "console",
                lambda m: errors.append(f"console.error: {m.text}") if m.type == "error" else None,
            )
            page.goto(url)
            page.wait_for_load_state("networkidle")

            verify_views(page)
            verify_cyber_cat_states(page)
            verify_neural_cortex_and_scanner_states(page)

            context.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not errors, f"Runtime errors observed: {errors}"
    print("\n>>> ALL 3 VIEWS, CYBER-CAT STATES, AND NEURAL CORTEX / SCANNER STATES VERIFIED! <<<")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
