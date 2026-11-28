"""Build the combined Android x86 export / strings / toolchain report.

Usage: python scripts/build_android_audit_report.py
"""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from pathlib import Path

ROOT = Path(r"E:\RobloxClientRecomp\rcr")
OUT = ROOT / "out"
CLIENTS = [
    ("mcpe012_ax86", "libminecraftpe.so (0.12.1)"),
    ("mcpe0132_ax86", "libminecraftpe.so"),
    ("mcpe0132_ax86_libgnustl", "libgnustl_shared.so"),
    ("mcpe0132_ax86_libfmod", "libfmod.so"),
]
TEMP_NAME_RE = re.compile(
    r"^(?:FUN_|fun_|sub_|SUB_|LAB_|DAT_|thunk_|nullsub_|j_|loc_|code_|"
    r"Unwind@|Catch@|__|IMAGE_|undefined|Ordinal)"
)


def esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def load_json(path: Path, default):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception:
        return default


def manifest_stats(client: str) -> dict:
    manifest = load_json(OUT / client / "match" / "manifest.json", {})
    rows = manifest.get("functions", [])
    counts = Counter(row.get("name_kind") or "none" for row in rows)
    return {
        "total": manifest.get("total", len(rows)),
        "written": manifest.get("written", sum(1 for r in rows if r.get("complete"))),
        "pseudo": sum(1 for r in rows if (OUT / client / "match" / r.get("pseudo", "")).is_file()),
        "asm": sum(1 for r in rows if (OUT / client / "match" / r.get("asm", "")).is_file()),
        "src": sum(1 for r in rows if (OUT / client / "match" / r.get("src", "")).is_file()),
        "named": sum(n for k, n in counts.items() if k not in ("none", "temporary")),
        "temporary": counts.get("temporary", 0),
        "report": (OUT / client / "report.html").is_file(),
    }


def temp_name_stats(client: str, hint_data: dict) -> dict:
    """Count temporary-style names and how many got an external PDB hint."""
    manifest = load_json(OUT / client / "match" / "manifest.json", {})
    rows = manifest.get("functions", [])
    temp = [row for row in rows if TEMP_NAME_RE.match(str(row.get("name") or ""))]
    hinted = {
        str(row.get("addr"))
        for row in hint_data.get("clients", {}).get(client, {}).get("functions", [])
        if row.get("hints")
    }
    return {
        "total": len(rows),
        "named": sum(1 for row in rows if (row.get("name_kind") or "") == "ghidra"),
        "temporary": len(temp),
        "temporary_kind": sum(
            1 for row in rows if (row.get("name_kind") or "") == "temporary"),
        "temporary_blank_kind": sum(
            1 for row in temp if not (row.get("name_kind") or "")),
        "temporary_with_hint": sum(1 for row in temp if str(row.get("addr")) in hinted),
        "temporary_without_hint": sum(
            1 for row in temp if str(row.get("addr")) not in hinted),
    }


def li(items) -> str:
    return "".join("<li>%s</li>" % esc(item) for item in items)


def code_block(lines) -> str:
    return "<pre>%s</pre>" % esc("\n".join(lines))


def main() -> int:
    findings = load_json(OUT / "android_toolchain_findings.json", {})
    uwp = load_json(OUT / "uwp_txt_hits.json", {"hits": 0, "examples": []})

    library_rows = []
    audit_rows = []
    review_rows = []
    for client, lib in CLIENTS:
        stats = manifest_stats(client)
        audit = load_json(OUT / client / "strings_audit.json", {})
        flagged = audit.get("suspicious_strings", [])
        reasons = Counter(item.get("reason", "") for item in flagged)
        library_rows.append(
            "<tr><td><a href='%s/report.html'>%s</a></td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(client), esc(client), esc(lib), esc(stats["total"]),
                esc(stats["written"]), esc(stats["pseudo"]), esc(stats["asm"]),
                esc(stats["src"]), "yes" if stats["report"] else "pending"))
        audit_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(lib), esc(audit.get("functions", "pending")),
                esc(audit.get("ghidra_functions", "pending")),
                esc(len(flagged)), esc(", ".join("%s=%d" % kv for kv in reasons.most_common()))))
        prune = load_json(OUT / client / "function_prune_report.json", {})
        review_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(lib), esc(audit.get("ghidra_base_delta", "pending")),
                esc(prune.get("deleted_fragments", "pending")),
                esc(prune.get("resized_gap_functions", "pending"))))

    hints = load_json(OUT / "symbol_hints" / "pdb_symbols.json", {})
    hint_source_rows = []
    for source in hints.get("sources", []):
        hint_source_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s / %s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(source.get("source_id")), esc(source.get("rank")),
                esc(source.get("guid")), esc(source.get("age")),
                esc(source.get("private_function_count", 0)),
                esc(source.get("public_record_count", 0)),
                esc(source.get("note", ""))))
    hint_client_rows = []
    for client, _lib in CLIENTS:
        data = hints.get("clients", {}).get(client, {})
        functions = data.get("functions", [])
        hint_client_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(client), esc(data.get("matched", 0)),
                esc(sum(len(f.get("hints", [])) for f in functions)),
                esc(sum(len(h.get("locals", [])) for f in functions for h in f.get("hints", [])))))

    temp_stats = {client: temp_name_stats(client, hints) for client, _lib in CLIENTS}
    temp_rows = []
    for client, stat in temp_stats.items():
        temp_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                esc(client), esc(stat["total"]), esc(stat["named"]),
                esc(stat["temporary"]), esc(stat["temporary_with_hint"]),
                esc(stat["temporary_without_hint"])))
    t012 = temp_stats["mcpe012_ax86"]

    txt_rows = []
    for addr, text in findings.get("android_txt_literals", {}).get(
            "libminecraftpe.so", {}).items():
        txt_rows.append("<tr><td>libminecraftpe.so</td><td>0x%s</td><td>%s</td></tr>" % (
            esc(addr), esc(text)))
    for example in uwp.get("examples", []):
        for line in example.get("lines", []):
            txt_rows.append("<tr><td>UWP %s</td><td>%s</td><td>%s</td></tr>" % (
                esc(example.get("file", "")), esc("pseudocode"), esc(line.strip('// '))))

    splash = load_json(OUT / "splash_assets" / "manifest.json", {})
    splash_rows = []
    for ref in splash.get("code_references", []):
        splash_rows.append(
            "<tr><td>libminecraftpe.so</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td>%s</td><td>%s</td></tr>" % (
                esc(ref.get("string", "")), esc(ref.get("literal_address", "")),
                esc(ref.get("function", "")), esc(ref.get("function_name", "")),
                esc(ref.get("role", ""))))
    for placement in splash.get("ui_placement", []):
        splash_rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s lines %s</td><td></td><td>%s</td>"
            "<td>%s</td></tr>" % (
                esc("assets"), esc(placement.get("control", "")),
                esc(placement.get("source", "")), esc(placement.get("lines", "")),
                esc(placement.get("renderer") or placement.get("texture") or ""),
                esc(placement.get("role", ""))))

    rec = findings.get("recommendation", {})
    evidence = "".join(
        "<li><strong>%s</strong> %s</li>" % (esc(e.get("claim", "")),
                                             esc(e.get("detail", "")))
        for e in findings.get("evidence", []))
    flags = code_block([
        "# Application.mk",
        *findings.get("application_mk", []),
        "",
        "# compiler (NDK defaults + Android.mk)",
        " ".join(findings.get("compiler_flags", [])),
        "",
        "# linker",
        " ".join(findings.get("linker_flags", [])),
        " ".join(findings.get("libraries", [])),
        "",
        "# then",
        "i686-linux-android-strip --strip-unneeded libminecraftpe.so",
    ])

    doc = """<!doctype html>
<html><head><meta charset="utf-8"><title>MCPE Android x86 export audit</title>
<style>
body{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1100px;color:#222}
h1,h2{color:#123} table{border-collapse:collapse;width:100%%;margin:1rem 0}
th,td{border:1px solid #ccd;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#eef3f8} code,pre{background:#f5f7fa;padding:.1rem .3rem}
pre{padding:1rem;overflow:auto;white-space:pre-wrap} .note{background:#fff8e1;padding:.8rem}
</style></head><body>
<h1>MCPE Android x86 export audit (0.12.1 + 0.13.2)</h1>
<p>The Android x86 projects were exported with Ghidra function discovery merged into the
rcr databases: MCPE 0.12.1 (<code>mcpe012_ax86</code>) and the three MCPE 0.13.2 libraries.
Each function has <code>pseudo/</code>, <code>asm/</code> and <code>src/</code>
files under its client's <code>match/</code> tree, plus a per-client HTML report. The 0.12
tree is a first-class contribution target with the same layout as the 0.13.2 tree.</p>
<p><strong>Contribution website:</strong> <a href="site/index.html">site/index.html</a>
— direct pages: <a href="site/mcpe012_ax86/index.html">mcpe012_ax86</a>,
<a href="site/mcpe0132_ax86/index.html">mcpe0132_ax86</a>,
<a href="site/mcpe0132_ax86_libgnustl/index.html">libgnustl_shared</a>,
<a href="site/mcpe0132_ax86_libfmod/index.html">libfmod</a>.</p>

<h2>Exported libraries</h2>
<table><tr><th>Client</th><th>Library</th><th>Total</th><th>Written</th><th>pseudo</th>
<th>asm</th><th>src</th><th>report</th></tr>%s</table>

<h2>Export review fixes</h2>
<p>A review of the generated <code>src/</code> files caught and corrected four
issues that would have made the tree unusable for byte matching:</p>
<ul>
<li>Ghidra's ELF loader added a fixed <code>0x10000</code> image-base delta. Function
addresses, bytes and sizes are now translated back into rcr's ELF address space.</li>
<li>rcr-only fragments that sit inside real Ghidra function bodies were deleted, so no
duplicate or mid-function entry points remain.</li>
<li>Gap functions were capped at 4096 bytes instead of inheriting multi-kilobyte reach
estimates.</li>
<li>Function sizes are now taken from the last decoded instruction's real byte length, so
single-byte tails such as <code>pop ebx</code>/<code>ret</code> are no longer dropped and
padding from the next function is not appended.</li>
<li>The <code>src/</code> metadata disassembly now uses x86 decoding; it had been using the
x64 default and showed <code>push rsi</code>/<code>[rsp]</code> for 32-bit code.</li>
</ul>
<p>The disassembly snippet in each <code>src/</code> file is intentionally limited to the
first 200 decoded instructions. The complete disassembly is in the matching
<code>asm/&lt;addr&gt;.asm</code> file, and matching uses the bytes stored in the analysis DB,
not the comment.</p>
<table><tr><th>Library</th><th>Ghidra base delta</th><th>Fragments removed</th>
<th>Gap functions resized</th></tr>%s</table>

<h2>String audit</h2>
<p>Symbol names, section names, relocations and GCC comments are ELF metadata, not string
literals used by the program. They were removed from function string lists and recorded in
<code>strings_audit.json</code> with the address and the reason. The original rcr evidence
also treated non-executable metadata sections as literals; that path is now filtered too.</p>
<table><tr><th>Library</th><th>DB functions</th><th>Ghidra functions</th>
<th>Flagged strings</th><th>Reasons</th></tr>%s</table>

<h2>.txt path strings</h2>
<p>The UWP pseudocode's <code>.txt</code> references are real data in the Android binary,
not metadata. They are present as raw printable runs in <code>.rodata</code>; the exact
addresses below were confirmed in <code>libminecraftpe.so</code>.</p>
<table><tr><th>Source</th><th>Address / location</th><th>String</th></tr>%s</table>

<h2>Title-menu banner / splash strings</h2>
<p>The changing phrases shown under the title logo are shipped runtime data in
<code>assets/splashes.json</code>, not compiled string literals in the ELF. The canonical
byte-exact copy is <code>out/splash_assets/splashes.json</code> (%s bytes, %s entries,
SHA256 <code>%s</code>); <code>splashes_list.txt</code> contains the same phrases one per line.
The binary stores only the JSON key <code>splashes</code> and asset paths such as
<code>splashes.json</code> and <code>gui/title.png</code>.</p>
<p>Labelled blocks in <code>pseudo/</code> and <code>src/</code> place the full 312-entry data
list in <code>002dfc40</code> (<code>SplashTextRenderer::_loadSplashes</code>) and shorter
reference blocks in <code>002e0c60</code>, <code>0045ad60</code> and <code>004eb420</code>.
The UI file <code>assets/ui/start_screen.json</code> places the <code>splash_text</code>
custom renderer under the title banner.</p>
<table><tr><th>Source</th><th>String / control</th><th>Address / location</th>
<th>Function addr</th><th>Function / value</th><th>Role</th></tr>%s</table>
<div class="note"><strong>Do not conflate:</strong> <code>random.splash</code> at
<code>0x0076fee5</code> is a water/fishing event string. The title-menu banner text is the
<code>splashes</code> array in <code>assets/splashes.json</code>.</div>

<h2>Cross-build PDB symbol hints</h2>
<p>Four Windows PDBs were parsed as <strong>external evidence only</strong>. Matching uses
normalized full names from the manifest plus the raw, demangled and class-qualified names in
each <code>pseudo/</code> header; there is no bare-name fallback and no PDB address is mapped
to an Android address. The export now keeps the full Ghidra decompilation for every function,
so the demangled/class evidence is available across the tree instead of only a small subset.
The 0.15 release PDB and its byte-identical Narration copy contain only public symbols.
The older Debug snapshot and the newer Legends PDB contain private symbols and are ranked
below the 0.15 build. Injected blocks in <code>pseudo/</code> and <code>src/</code> are
labelled and can be regenerated with <code>inject_pdb_symbol_hints.py</code>.</p>
<p>Review pass: local names are now deduplicated across all hints in one file. For 1-4 byte
stubs/thunks the injected block keeps the name match but omits locals and global/public refs,
because a full cross-build function's locals do not describe a one-byte <code>ret</code>.
Trailing bytes that Capstone cannot decode are labelled explicitly in <code>src/</code> and
<code>asm/</code>; the stored DB bytes remain authoritative for matching.</p>
<table><tr><th>Source</th><th>Rank</th><th>PDB GUID / age</th><th>Private functions</th>
<th>Public records</th><th>Note</th></tr>%s</table>
<table><tr><th>Client</th><th>Matched functions</th><th>Hints</th>
<th>Local name occurrences</th></tr>%s</table>
<div class="note"><strong>Important:</strong> these local names are not authoritative for the
Android x86 target. Ghidra's <code>local_*</code>/<code>iVar*</code> names remain the target-side
representation; use PDB names only as review hints after confirming the bytes.</div>

<h2>Temporary-name functions</h2>
<p>PDB hints never rename a function; they are labelled comments only. A function is counted
as temporary when its manifest name starts with an rcr/Ghidra temporary prefix such as
<code>sub_</code>, <code>FUN_</code>, <code>loc_</code> or <code>thunk_</code>. MCPE 0.12
Android x86 has %s temporary-style names out of %s functions; %s of those received an
external PDB full-name hint, leaving %s with only a temporary name.</p>
<table><tr><th>Client</th><th>Functions</th><th>Ghidra-named</th><th>Temporary-style</th>
<th>With PDB hint</th><th>Still temporary</th></tr>%s</table>

<h2>Exact toolchain for function matching</h2>
<p><strong>Use Android NDK %s, x86 GCC 4.8, gold 1.11, GNU STL shared, android-9,
release.</strong> Compiler: <code>%s</code></p>
<h3>Build flags</h3>
%s
<h3>Evidence</h3>
<ul>%s</ul>
<div class="note"><strong>FMOD caveat:</strong> <code>libfmod.so</code> is a reused vendor
blob with no MCPE source. Match it against the shipped binary / matching FMOD 4 SDK rather
than trying to rebuild it from MCPE source.</div>
</body></html>""" % (
        "".join(library_rows), "".join(review_rows), "".join(audit_rows),
        "".join(txt_rows),
        esc(splash.get("source_bytes", "")), esc(splash.get("entry_count", "")),
        esc(splash.get("source_sha256", "")), "".join(splash_rows),
        "".join(hint_source_rows), "".join(hint_client_rows),
        esc(t012["temporary"]), esc(t012["total"]),
        esc(t012["temporary_with_hint"]), esc(t012["temporary_without_hint"]),
        "".join(temp_rows),
        esc(rec.get("ndk", "")), esc(rec.get("compiler", "")), flags, evidence)

    path = OUT / "mcpe0132_android_x86_report.html"
    path.write_text(doc, encoding="utf-8")
    print("report:", path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
