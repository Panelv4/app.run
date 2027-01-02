#!/usr/bin/env python3
"""Build a single standalone Web Audit Studio file.

Bundles the entire ``audit_studio`` package and the static UI into one
self-contained ``web_audit_studio_standalone.py`` that runs with only a Python
3.9+ interpreter — no repository, no extra files, no dependencies.

Usage:
    python tools/build_standalone.py [output_path]
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "audit_studio")
STATIC = os.path.join(PKG, "static")

MODULES = [
    "__init__.py", "config.py", "models.py", "normalize.py", "redaction.py",
    "state.py", "httpclient.py", "htmlparse.py", "sitemap.py", "jsextract.py",
    "domdetect.py", "fingerprint.py", "tamper.py", "crawler.py", "dataleak.py", "xss.py",
    "sqli_cases.py", "sqli.py", "httpresp.py", "accesscontrol.py", "headers.py",
    "reporting.py", "scanner.py", "server.py", "payloads.py",
    "notify.py",
]
STATIC_FILES = ["index.html", "app.js", "styles.css"]


def read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


HEADER = '''#!/usr/bin/env python3
"""Web Audit Studio 2.0 — standalone single-file build.

This file bundles the complete application. Run it directly:

    python web_audit_studio_standalone.py            # launch dashboard
    python web_audit_studio_standalone.py --target https://target.example

Requires only Python 3.9+ (standard library). No dependencies.
"""
'''

BOOTSTRAP = r'''

# ============================= STANDALONE BOOTSTRAP =============================
import os as _os, sys as _sys, tempfile as _tempfile, traceback as _tb

def _bootstrap_err(msg):
    _sys.stderr.write("WEB AUDIT STUDIO ERROR: %s\n" % msg)
    _sys.stderr.flush()

try:
    _EMBEDDED_MODULES = MODULES_PLACEHOLDER
    _EMBEDDED_STATIC = STATIC_PLACEHOLDER
    _EMBEDDED_LAUNCHER = LAUNCHER_PLACEHOLDER


    def _materialize():
        base = _tempfile.mkdtemp(prefix="was_standalone_")
        pkg_dir = _os.path.join(base, "audit_studio")
        static_dir = _os.path.join(pkg_dir, "static")
        _os.makedirs(static_dir, exist_ok=True)
        for name, src in _EMBEDDED_MODULES.items():
            path = _os.path.join(pkg_dir, name)
            _os.makedirs(_os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(src)
        for name, content in _EMBEDDED_STATIC.items():
            with open(_os.path.join(static_dir, name), "w", encoding="utf-8") as fh:
                fh.write(content)
        with open(_os.path.join(base, "web_audit_studio.py"), "w", encoding="utf-8") as fh:
            fh.write(_EMBEDDED_LAUNCHER)
        _os.environ["WAS_STATIC_DIR"] = static_dir
        _sys.path.insert(0, base)
        return base


    _sys.stderr.write("Web Audit Studio 2.0.0 — starting...\n")
    _sys.stderr.flush()
    _materialize()
    _sys.stderr.write("Materialized modules. Launching dashboard...\n")
    _sys.stderr.flush()

    from web_audit_studio import main as _was_main  # noqa: E402

    if __name__ == "__main__":
        raise SystemExit(_was_main())
except Exception:
    _sys.stderr.write("WEB AUDIT STUDIO ERROR: Failed to start. Traceback:\n" + _tb.format_exc())
    _sys.stderr.flush()
    raise
'''


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "web_audit_studio_standalone.py")
    modules = {m: read(os.path.join(PKG, m)) for m in MODULES}
    statics = {s: read(os.path.join(STATIC, s)) for s in STATIC_FILES}
    launcher_src = read(os.path.join(ROOT, "web_audit_studio.py"))

    bootstrap = (BOOTSTRAP
                 .replace("MODULES_PLACEHOLDER", repr(modules))
                 .replace("STATIC_PLACEHOLDER", repr(statics))
                 .replace("LAUNCHER_PLACEHOLDER", repr(launcher_src)))

    with open(out, "w", encoding="utf-8") as fh:
        fh.write(HEADER)
        fh.write(bootstrap)

    size = os.path.getsize(out)
    print(f"standalone built: {out} ({size / 1024:.1f} KiB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
