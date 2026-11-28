"""Build a small static website for the Android x86 contribution projects.

Outputs:
    out/site/index.html
    out/site/<client>/index.html

Usage:
    python scripts/build_project_website.py
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
OUT = ROOT / "out"
SITE = OUT / "site"

CLIENTS = (
    "mcpe012_ax86",
    "mcpe0132_ax86",
    "mcpe0132_ax86_libgnustl",
    "mcpe0132_ax86_libfmod",
)
LABELS = {
    "mcpe012_ax86": "MCPE 0.12.1 Android x86",
    "mcpe0132_ax86": "MCPE 0.13.2 libminecraftpe",
    "mcpe0132_ax86_libgnustl": "MCPE 0.13.2 libgnustl_shared",
    "mcpe0132_ax86_libfmod": "MCPE 0.13.2 libfmod",
}
TEMP_RE = re.compile(
    r"^(?:FUN_|fun_|sub_|SUB_|LAB_|DAT_|thunk_|nullsub_|j_|loc_|code_|"
    r"Unwind@|Catch@|__|IMAGE_|undefined|Ordinal)"
)

CSS = """
body{font:15px/1.55 system-ui,sans-serif;max-width:1100px;margin:2rem auto;color:#1d2733;padding:0 1rem}
h1,h2{color:#123} a{color:#125ea8} table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #ccd;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#eef3f8} code,pre{background:#f4f6f9;padding:.1rem .3rem}
pre{padding:1rem;overflow:auto;white-space:pre-wrap}
.card{border:1px solid #ccd;border-radius:8px;padding:1rem;margin:1rem 0;background:#fafbfd}
.hint{background:#fff8e1;padding:.8rem;border-left:4px solid #e0ad2b}
nav a{margin-right:1rem}
"""


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def load_json(path: Path, default):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return default


def page(title: str, body: str, *, projects_href: str = "index.html",
         report_href: str = "../mcpe0132_android_x86_report.html") -> str:
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>{esc(title)}</title>
<style>{CSS}</style></head><body>
<nav><a href="{esc(projects_href)}">Projects</a><a href="{esc(report_href)}">Combined report</a></nav>
<h1>{esc(title)}</h1>
{body}
</body></html>
"""


def client_stats(client: str, hints: dict) -> dict:
    root = OUT / client / "match"
    manifest = load_json(root / "manifest.json", {})
    rows = manifest.get("functions", [])
    hinted = {
        str(row.get("addr"))
        for row in hints.get("clients", {}).get(client, {}).get("functions", [])
        if row.get("hints")
    }
    temp = [row for row in rows if TEMP_RE.match(str(row.get("name") or ""))]
    written = sum(1 for row in rows if row.get("complete"))
    return {
        "client": client,
        "label": LABELS[client],
        "total": len(rows),
        "written": written,
        "pseudo": sum(1 for row in rows if (root / row.get("pseudo", "")).is_file()),
        "asm": sum(1 for row in rows if (root / row.get("asm", "")).is_file()),
        "src": sum(1 for row in rows if (root / row.get("src", "")).is_file()),
        "named": sum(
            1 for row in rows if (row.get("name_kind") or "") == "ghidra"),
        "temp": temp,
        "temp_count": len(temp),
        "temp_with_hint": sum(
            1 for row in temp if str(row.get("addr")) in hinted),
        "temp_without_hint": sum(
            1 for row in temp if str(row.get("addr")) not in hinted),
        "hint_matched": hints.get("clients", {}).get(client, {}).get("matched", 0),
        "report": (OUT / client / "report.html").is_file(),
    }


def project_card(stat: dict, link_prefix: str = "") -> str:
    href = f"{link_prefix}{stat['client']}/index.html"
    return f"""<div class="card">
<h2><a href="{esc(href)}">{esc(stat['label'])}</a></h2>
<p><code>{esc(stat['client'])}</code> — {stat['total']} functions,
{stat['written']} complete, {stat['temp_count']} temporary-style names
({stat['temp_without_hint']} still without a PDB hint).</p>
<p><a href="{esc(href)}">Open contribution page</a></p>
</div>"""


def index_page(stats: list[dict]) -> str:
    cards = "\n".join(project_card(stat) for stat in stats)
    return page("Android x86 contribution projects", f"""
<p>This website exposes the exported rcr trees used for byte matching. Pick a project,
claim a function, read its <code>pseudo/</code> and <code>asm/</code>, then edit the matching
worker in <code>src/</code>.</p>
{cards}
<div class="hint"><strong>PDB local names are external hints only.</strong>
They are comment blocks in <code>pseudo/</code> and <code>src/</code>; target bytes remain
authoritative and no PDB address is mapped to an Android address.</div>
""")


def function_rows(client: str, temp: list[dict], hints: dict) -> str:
    hinted = {
        str(row.get("addr"))
        for row in hints.get("clients", {}).get(client, {}).get("functions", [])
        if row.get("hints")
    }
    lines = []
    for row in temp:
        addr = esc(row.get("addr", ""))
        name = esc(row.get("name", ""))
        hint = "yes" if str(row.get("addr")) in hinted else "no"
        base = f"../../{client}/match"
        lines.append(
            f"<tr><td><code>{addr}</code></td><td><code>{name}</code></td>"
            f"<td>{hint}</td>"
            f"<td><a href='{base}/pseudo/{addr}.cpp'>pseudo</a></td>"
            f"<td><a href='{base}/asm/{addr}.asm'>asm</a></td>"
            f"<td><a href='{base}/src/{addr}.cpp'>src</a></td></tr>"
        )
    return "\n".join(lines)


def client_page(stat: dict, hints: dict) -> str:
    client = stat["client"]
    tree_root = f"../../{client}"
    extra = ""
    if client == "mcpe012_ax86":
        extra = f"""<p><strong>Contributor guide:</strong>
<a href="{tree_root}/PROJECT.md">PROJECT.md</a></p>
<pre>python -m rcr analyze mcpe012_ax86
python scripts/run_android_ghidra_export.py work\\android_so\\mcpe012_ax86_libminecraftpe.so mcpe012_ax86
python scripts/import_ghidra_functions.py mcpe012_ax86
python -m rcr export tree mcpe012_ax86 --no-resume
python -m rcr report mcpe012_ax86
python scripts/extract_pdb_symbol_hints.py
python scripts/inject_pdb_symbol_hints.py --client mcpe012_ax86
python scripts/build_android_audit_report.py
python scripts/build_project_website.py</pre>"""
    return page(stat["label"], f"""
<p><a href="../index.html">All projects</a> |
<a href="{tree_root}/report.html">Alignment report</a> |
<a href="{tree_root}/match/manifest.json">manifest.json</a></p>
{extra}
<table>
<tr><th>Metric</th><th>Value</th></tr>
<tr><td>Functions</td><td>{stat['total']}</td></tr>
<tr><td>Complete</td><td>{stat['written']}</td></tr>
<tr><td>pseudo / asm / src</td><td>{stat['pseudo']} / {stat['asm']} / {stat['src']}</td></tr>
<tr><td>Ghidra-named</td><td>{stat['named']}</td></tr>
<tr><td>Temporary-style names</td><td>{stat['temp_count']}</td></tr>
<tr><td>Temp with PDB hint</td><td>{stat['temp_with_hint']}</td></tr>
<tr><td>Temp without PDB hint</td><td>{stat['temp_without_hint']}</td></tr>
<tr><td>PDB-matched functions</td><td>{stat['hint_matched']}</td></tr>
</table>
<div class="hint"><strong>How to contribute:</strong>
open a <code>src/&lt;addr&gt;.cpp</code> worker, use the matching
<code>pseudo/&lt;addr&gt;.cpp</code> and <code>asm/&lt;addr&gt;.asm</code> as references,
and verify compiled bytes against the target. PDB names are review hints, not names
you can paste in without checking bytes.</div>
<h2>Temporary-name functions</h2>
<table>
<tr><th>Address</th><th>Name</th><th>PDB hint</th><th>Pseudo</th><th>ASM</th><th>SRC</th></tr>
{function_rows(client, stat['temp'], hints)}
</table>
""", projects_href="../index.html",
         report_href="../../mcpe0132_android_x86_report.html")


def main() -> int:
    hints = load_json(OUT / "symbol_hints" / "pdb_symbols.json", {})
    stats = [client_stats(client, hints) for client in CLIENTS]
    SITE.mkdir(parents=True, exist_ok=True)
    (SITE / "index.html").write_text(index_page(stats), encoding="utf-8", newline="\n")
    for stat in stats:
        folder = SITE / stat["client"]
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "index.html").write_text(
            client_page(stat, hints), encoding="utf-8", newline="\n")
    print("website:", SITE / "index.html")
    for stat in stats:
        print(f"  {stat['client']}: {SITE / stat['client'] / 'index.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
