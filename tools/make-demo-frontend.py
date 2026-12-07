"""Sync the public/demo frontend bundle byte-identically from gui/dist/.

AGENTS.md and the CI frontend quality gates require `gui/dist/` and
`gui/dist-demo/` to stay byte-identical across every asset file while also
verifying that core 3-tab HTML anchors (`#scan-view`, `#view-agents`,
`#cleanup-view`, `.wordmark`) are intact.
"""
from __future__ import annotations

import hashlib
import importlib.util
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "gui" / "dist"
OUT = ROOT / "gui" / "dist-demo"

REQUIRED_ANCHORS = (
    '<div class="wordmark">C.U.R.E</div>',
    'id="scan-view"',
    'id="view-agents"',
    'id="cleanup-view"',
    'id="vr-cat-stage"',
    'id="ar-oculus-core"',
    'id="sm-oculus-core"',
)


def sync_dev_shell() -> None:
    dev_helper = ROOT / "gui" / "devtools" / "make-dev-shell.py"
    if not dev_helper.is_file():
        return
    spec = importlib.util.spec_from_file_location("make_dev_shell", dev_helper)
    if spec is None or spec.loader is None:
        raise SystemExit(f"unable to load {dev_helper}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    production = (DIST / "index.html").read_text(encoding="utf-8")
    (DIST / "index.dev.html").write_text(
        module.build(production), encoding="utf-8", newline="\n"
    )


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    html_path = DIST / "index.html"
    if not html_path.is_file():
        raise SystemExit(f"missing production index: {html_path}")

    html = html_path.read_text(encoding="utf-8")
    for anchor in REQUIRED_ANCHORS:
        if anchor not in html:
            raise SystemExit(f"index.html anchor not found: {anchor}")

    sync_dev_shell()

    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir(parents=True, exist_ok=True)

    files = sorted(p for p in DIST.iterdir() if p.is_file())
    if not files:
        raise SystemExit(f"no frontend files found under {DIST}")

    for src in files:
        dst = OUT / src.name
        shutil.copy2(src, dst)
        if sha256_file(src) != sha256_file(dst):
            raise SystemExit(f"byte-parity mismatch after copy: {src.name}")

    print(f"synced {len(files)} files byte-identically: {DIST} -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
