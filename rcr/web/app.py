"""A small, dependency-free public website for RCR projects."""

from __future__ import annotations

import gzip
import html
import json
import os
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlencode, urlparse

from ..leaderboard import leaderboard_rows
from ..util import WORKSPACE
from .catalog import Catalog, Project
from .http_cache import (
    ProjectProgressCache, StaticAssetStore, etag_matches, weak_etag,
)
from .progress import project_function, project_functions


HTML_CACHE_CONTROL = "public, max-age=10, s-maxage=10, stale-while-revalidate=30"
STATIC_CACHE_CONTROL = "public, max-age=14400"
GZIP_MIN_SIZE = 512

_WINDOWS_RESERVED_FILENAMES = {
    "CON", "PRN", "AUX", "NUL", "CLOCK$", "CONIN$", "CONOUT$",
    *(f"COM{number}" for number in range(1, 10)),
    *(f"LPT{number}" for number in range(1, 10)),
}


def _safe_download_filename(filename: str) -> bool:
    """Return whether a filename is safe on Windows and POSIX filesystems."""
    if not filename or filename != filename.strip():
        return False
    if filename in {".", ".."} or "/" in filename or "\\" in filename:
        return False
    if any(ord(character) < 32 or character in '<>:"|?*'
           for character in filename):
        return False
    if filename.endswith((" ", ".")):
        return False
    return filename.split(".", 1)[0].upper() not in _WINDOWS_RESERVED_FILENAMES


PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="description" content="{description}">
<meta name="theme-color" content="#2f3338">
<meta property="og:type" content="website">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<title>{title} · RCR</title>
<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/retro.css">
<script src="/static/app.js" defer></script>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<header class="site-header">
  <div class="header-inner">
    <a class="brand">
      <span class="brand-mark" aria-hidden="true">R</span>
      <span class="brand-copy"><b>RCR</b><small>Decompilation Hub</small></span>
    </a>
    <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="primary-nav">
      <span class="sr-only">Toggle navigation</span><span></span><span></span><span></span>
    </button>
    <nav id="primary-nav" aria-label="Primary navigation">
      <a href="/#projects">Projects</a>
      <a href="/#how-it-works">How it works</a>
      <a href="/downloads">Downloads</a>
      <a href="/leaderboard">Leaderboard</a>
      <a class="nav-cta" href="/contribute">Contribute</a>
    </nav>
  </div>
</header>
<main id="main-content" class="page">
{content}
</main>
<footer class="site-footer-no-line">
    <p class="footer-note">Intelinsidecomputer 2026</p>
</footer>
</body>
</html>"""


def _page(title: str, content: str,
          description: str = "Track and contribute to open game-client decompilation projects.") -> bytes:
    return PAGE.format(
        title=html.escape(title),
        description=html.escape(description),
        content=content,
    ).encode("utf-8")


def _progress_bar(progress: dict[str, Any]) -> str:
    total = max(1, int(progress.get("total") or 0))
    matched = int(progress.get("matched") or 0)
    partial = int(progress.get("partial") or 0)
    matched_width = matched * 100 / total
    partial_width = partial * 100 / total
    return f"""
<div class="progress" role="progressbar" aria-label="Decompilation progress"
     aria-valuemin="0" aria-valuemax="{total}" aria-valuenow="{matched}"
     aria-valuetext="{matched:,} matched and {partial:,} partial of {total:,} functions">
  <span class="bar-matched" style="width:{matched_width:.4f}%"></span>
  <span class="bar-partial" style="width:{partial_width:.4f}%"></span>
</div>"""


def _bucket_cards(progress: dict[str, Any]) -> str:
    buckets = (
        ("matched", "Matched", "good"),
        ("partial", "Partial", "warn"),
        ("not_started", "Not started", "neutral"),
        ("needs_work", "Needs work", "neutral"),
        ("in_progress", "In progress", "info"),
        ("skipped", "Skipped", "muted"),
    )
    cards = []
    for key, label, style in buckets:
        cards.append(
            f'<div class="stat {style}"><strong>{int(progress.get(key) or 0):,}</strong>'
            f'<span>{html.escape(label)}</span></div>')
    return '<div class="stats">' + "".join(cards) + "</div>"


_FUNCTION_STATUS_LABELS = {
    "all": "All functions",
    "needs_work": "Needs work",
    "not_started": "Not started",
    "matched": "Matched",
    "partial": "Partial",
    "in_progress": "In progress",
    "skipped": "Skipped",
}


def _function_table(functions: list[dict[str, Any]], project: Project) -> str:
    if not functions:
        return ('<div class="empty-state"><b>No functions in this view.</b>'
                '<p>Try another status or search term.</p></div>')
    rows = []
    for function in functions:
        address = str(function.get("addr") or "")
        name = str(function.get("name") or "")
        status = str(function.get("status") or "unmatched")
        score = float(function.get("score") or 0)
        attempts = int(function.get("attempts") or 0)
        query = urlencode({"project": project.project_id, "addr": address})
        rows.append(f"""
<tr>
  <td><code class="address">{html.escape(address)}</code></td>
  <td><span class="symbol-name">{html.escape(name or 'Unnamed function')}</span></td>
  <td>{int(function.get('size') or 0):,} B</td>
  <td>{html.escape(str(function.get('owner') or function.get('band') or '—'))}</td>
  <td><span class="status-badge {html.escape(status)}">{html.escape(_FUNCTION_STATUS_LABELS.get(status, status.replace('_', ' ')))}</span></td>
  <td>{f'{score:.0f}%' if score > 0 else '—'}</td>
  <td>{attempts:,}</td>
  <td><a class="row-action" href="/contribute?{query}">Work on this →</a></td>
</tr>""")
    return f"""
<div class="table-wrap"><table class="function-table">
  <thead><tr><th scope="col">Address</th><th scope="col">Symbol</th><th scope="col">Size</th><th scope="col">Area</th><th scope="col">Status</th><th scope="col">Score</th><th scope="col">Attempts</th><th scope="col"><span class="sr-only">Contribution</span></th></tr></thead>
  <tbody>{''.join(rows)}</tbody>
</table></div>"""


def _function_explorer_page(project: Project, index: dict[str, Any]) -> str:
    query = str(index.get("query") or "")
    selected = str(index.get("status") or "all")
    page = int(index.get("page") or 1)
    pages = int(index.get("pages") or 1)
    total = int(index.get("total") or 0)
    function_label = "function" if total == 1 else "functions"
    options = "".join(
        f'<option value="{html.escape(value)}"{" selected" if value == selected else ""}>'
        f'{html.escape(label)}</option>'
        for value, label in _FUNCTION_STATUS_LABELS.items())
    base_path = f"/projects/{html.escape(project.project_id)}/functions"

    def page_url(number: int) -> str:
        values = {"status": selected}
        if query:
            values["q"] = query
        if number > 1:
            values["page"] = number
        return f"{base_path}?{urlencode(values)}"

    pagination = ""
    if pages > 1:
        previous_link = (f'<a class="page-button" href="{html.escape(page_url(page - 1))}">← Previous</a>'
                         if page > 1 else '<span class="page-button disabled">← Previous</span>')
        next_link = (f'<a class="page-button" href="{html.escape(page_url(page + 1))}">Next →</a>'
                     if page < pages else '<span class="page-button disabled">Next →</span>')
        pagination = f'<div class="pagination">{previous_link}<span>Page {page} of {pages}</span>{next_link}</div>'

    error = ""
    if index.get("error"):
        error = f'<div class="notice error">{html.escape(str(index["error"]))}</div>'
    return f"""
<div class="breadcrumb"><a href="/">Projects</a><span>/</span><a href="/projects/{html.escape(project.project_id)}">{html.escape(project.project_id)}</a><span>/</span>Functions</div>
<section class="explorer-heading">
  <div><span class="eyebrow">Public function index</span><h1>Explore {html.escape(project.title)}</h1><p>Search the canonical function universe, inspect verified status, and choose a target to reconstruct.</p></div>
  <a class="button accent" href="/contribute?project={html.escape(project.project_id)}">Contribute</a>
</section>
<form class="filter-bar" method="get" action="{base_path}">
  <label class="search-field"><span>Search functions</span><input type="search" name="q" value="{html.escape(query)}" placeholder="Address, symbol, or area" autocomplete="off"></label>
  <label><span>Status</span><select name="status">{options}</select></label>
  <button class="button primary" type="submit">Apply filters</button>
</form>
{error}
<div class="results-summary"><b>{total:,}</b> {function_label} in this view · <span>{html.escape(_FUNCTION_STATUS_LABELS.get(selected, selected))}</span></div>
{_function_table(list(index.get('functions') or []), project)}
{pagination}"""


def _project_card(project: Project, progress: dict[str, Any]) -> str:
    warnings = progress.get("warnings") or []
    warning = ""
    if warnings:
        warning = ('<div class="notice warning"><b>Published data needs attention:</b> '
                   + html.escape("; ".join(warnings)) + "</div>")
    total = int(progress.get("total") or 0)
    matched = int(progress.get("matched") or 0)
    partial = int(progress.get("partial") or 0)
    exact_percent = (matched * 100 / total) if total else 0
    return f"""
<article class="project-card">
  <div class="project-card-top">
    <div>
      <span class="eyebrow">Active decompilation</span>
      <h3>{html.escape(project.title)}</h3>
      <p>{html.escape(project.subtitle)} · {html.escape(project.platform)} {html.escape(project.architecture)}</p>
    </div>
    <span class="platform-pill">{html.escape(project.platform)}</span>
  </div>
  <div class="project-progress-copy"><b>{exact_percent:.2f}%</b><span>exactly matched</span></div>
  {_progress_bar(progress)}
  <div class="project-mini-stats">
    <span><b>{total:,}</b> functions</span>
    <span><b>{matched:,}</b> matched</span>
    <span><b>{partial:,}</b> partial</span>
    <span><b>{int(progress.get('needs_work') or 0):,}</b> needs work</span>
  </div>
  {warning}
  <div class="button-row">
    <a class="button primary" href="/projects/{html.escape(project.project_id)}" aria-label="View project: {html.escape(project.title)}">View project</a>
    <a class="button secondary" href="/projects/{html.escape(project.project_id)}/functions" aria-label="Browse functions: {html.escape(project.title)}">Browse functions</a>
  </div>
</article>"""


def _dashboard(catalog: Catalog, progress: dict[str, dict[str, Any]]) -> str:
    site = catalog.site
    projects = catalog.projects()
    totals = {
        key: sum(int(progress.get(project.project_id, {}).get(key) or 0)
                 for project in projects)
        for key in ("total", "matched", "partial", "needs_work", "not_started")
    }
    featured = catalog.get("mcpe0132_ax86") or (projects[0] if projects else None)
    queue = []
    if featured is not None:
        queue = project_functions(
            featured, status="needs_work", per_page=10)["functions"]
    cards = "".join(_project_card(project, progress.get(project.project_id, {}))
                    for project in projects)
    queue_preview = _function_table(queue, featured) if featured is not None else ""
    return f"""
<section class="hero">
  <div class="hero-copy">
    <span class="eyebrow light">Open decompilation effort</span>
    <h1>Recover the code<br>that shipped.</h1>
    <p>{html.escape(site.tagline or "Explore open client targets, follow verified progress, and help reconstruct the missing source.")}</p>
    <div class="hero-actions">
      <a class="button accent" href="#projects">Explore projects</a>
      <a class="button ghost-light" href="/contribute">Start contributing</a>
    </div>
  </div>
  <div class="hero-panel">
    <div class="hero-panel-label"><span class="live-dot"></span>Live decompilation status</div>
    <div class="hero-total"><b>{totals['total']:,}</b><span>functions tracked</span></div>
    <div class="hero-grid">
      <div><b>{totals['matched']:,}</b><span>exact matches</span></div>
      <div><b>{totals['partial']:,}</b><span>partial matches</span></div>
      <div><b>{totals['needs_work']:,}</b><span>need another pass</span></div>
      <div><b>{len(projects):,}</b><span>client targets</span></div>
    </div>
    <p class="hero-note">Only the matching server can award an exact or partial status.</p>
  </div>
</section>

<section id="projects" class="section-block">
  <div class="section-heading"><div><span class="eyebrow">Project index</span><h2>Choose a target</h2></div><p>Each project publishes its complete function universe, compiler profile, and verified progress.</p></div>
  <div class="project-grid">{cards}</div>
</section>

<section id="how-it-works" class="section-block process-section">
  <div class="section-heading"><div><span class="eyebrow">A reproducible workflow</span><h2>How a contribution becomes a match</h2></div><p>No unverifiable “looks right” submissions. Every result is compiled and compared on the matching server.</p></div>
  <div class="process-grid">
    <article><span>01</span><h3>Choose a function</h3><p>Browse the public function index, inspect its status, and pick work that needs another pass.</p></article>
    <article><span>02</span><h3>Reconstruct locally</h3><p>The native client pulls the target, exact legacy toolchain, and working source to your own machine.</p></article>
    <article><span>03</span><h3>Submit for verification</h3><p>The server compiles with the trusted compiler matrix and records the best authoritative score.</p></article>
  </div>
</section>

{f'<section class="section-block queue-section"><div class="section-heading"><div><span class="eyebrow">Ready for another pass</span><h2>Latest work queue</h2></div><a class="text-link" href="/projects/{html.escape(featured.project_id)}/functions?status=needs_work">View the full queue →</a></div>{queue_preview}</section>' if featured is not None else ''}

<section class="contribution-banner">
  <div><span class="eyebrow light">Your machine, your contribution</span><h2>Be the part of an new era</h2><p>Download the native client, setup it on your device, and work on any available project.</p></div>
  <div class="banner-actions"><a class="button accent" href="/contribute">Contribution guide</a><a class="button ghost-light" href="/downloads">Get the client</a></div>
</section>"""


def _project_detail(project: Project, progress: dict[str, Any]) -> str:
    warnings = progress.get("warnings") or []
    warning = ""
    if warnings:
        warning = ('<div class="notice warning"><b>Published data needs attention:</b> '
                   + html.escape("; ".join(warnings)) + "</div>")
    files = progress.get("files") or {}
    total = int(progress.get("total") or 0)
    matched = int(progress.get("matched") or 0)
    exact_percent = (matched * 100 / total) if total else 0
    queue = project_functions(
        project, status="needs_work", per_page=10)["functions"]
    return f"""
<div class="breadcrumb"><a href="/">Projects</a><span>/</span>{html.escape(project.project_id)}</div>
<section class="project-hero">
  <div class="project-hero-copy">
    <span class="eyebrow light">Decompilation target</span>
    <h1>{html.escape(project.title)}</h1>
    <p>{html.escape(project.subtitle)}. Explore the function universe or contribute a verified decompilation from your own computer.</p>
    <div class="hero-actions"><a class="button accent" href="/contribute?project={html.escape(project.project_id)}">Contribute to this project</a><a class="button ghost-light" href="/projects/{html.escape(project.project_id)}/functions">Browse functions</a></div>
  </div>
  <div class="project-score-card"><span>Exact decompilation</span><b>{exact_percent:.2f}%</b><p>{matched:,} of {total:,} functions matched</p></div>
</section>
<section class="project-overview">
  <div class="project-main">
    {_progress_bar(progress)}
    {_bucket_cards(progress)}
    {warning}
    <div class="section-heading compact"><div><span class="eyebrow">Available now</span><h2>Functions needing another pass</h2></div><a class="text-link" href="/projects/{html.escape(project.project_id)}/functions?status=needs_work">Open explorer →</a></div>
    {_function_table(queue, project)}
  </div>
  <aside class="project-facts">
    <h2>Project facts</h2>
    <dl><div><dt>Target</dt><dd>{html.escape(project.platform)} {html.escape(project.architecture)}</dd></div><div><dt>RCR project</dt><dd><code>{html.escape(project.project_id)}</code></dd></div><div><dt>Exact compiler</dt><dd><code>{html.escape(project.toolchain)}</code></dd></div><div><dt>Exported files</dt><dd>{int(files.get('pseudo_files') or 0):,} pseudo · {int(files.get('asm_files') or 0):,} asm · {int(files.get('src_files') or 0):,} src</dd></div><div><dt>Not started</dt><dd>{int(progress.get('not_started') or 0):,} functions</dd></div><div><dt>Needs work</dt><dd>{int(progress.get('needs_work') or 0):,} functions</dd></div></dl>
    <div class="facts-callout"><b>Reproducible by design</b><p>Project data, flags, compiler identity, and the server's final score are all recorded.</p></div>
  </aside>
</section>"""


def _server_endpoint(catalog: Catalog) -> str:
    """Return the deployment's server URL or an explicit replacement marker."""
    return catalog.site.matching_server_url or "<MATCHING_SERVER_URL>"


def _download_base(catalog: Catalog) -> str:
    """Return the public base URL used by the one-line installer."""
    value = (catalog.site.download_base_url
             or catalog.site.matching_server_url).rstrip("/")
    return value or "<DOWNLOAD_BASE_URL>"


def _installer_script(catalog: Catalog) -> bytes:
    """Return the public shell installer with deployment URLs substituted."""
    template = Path(__file__).with_name(
        "install-rcr.sh.tpl").read_text(encoding="utf-8")
    return template.replace(
        "__RCR_DOWNLOAD_BASE_URL__", _download_base(catalog)
    ).replace(
        "__RCR_SERVER_URL__", _server_endpoint(catalog)
    ).encode("utf-8")


def _downloads_page(catalog: Catalog, download_dir: Path) -> str:
    rows = []
    all_downloads = list(catalog.downloads())
    for project in catalog.projects():
        all_downloads.extend(project.downloads)
    seen = set()
    for download in all_downloads:
        if download.file in seen:
            continue
        seen.add(download.file)
        path = download_dir / download.file
        available = path.exists()
        badge = ' <span class="mini-badge">preferred release</span>' if download.recommended else ""
        size = ""
        if download.size_bytes:
            size = f"{download.size_bytes / 1024 / 1024:.1f} MB"
        elif available:
            size = f"{path.stat().st_size / 1024 / 1024:.1f} MB"
        if available:
            # The checksum is a content version.  Putting it in the URL keeps
            # proxies from serving an older archive cached under the bare name.
            version = ("?" + urlencode({"v": download.sha256})
                       if download.sha256 else "")
            action = (
                f'<a class="button primary" '
                f'href="/downloads/file/{html.escape(download.file)}'
                f'{html.escape(version)}">Download</a>'
            )
            availability = '<span class="availability available">Available</span>'
        else:
            action = '<span class="disabled button">Release pending</span>'
            availability = '<span class="availability">Not published</span>'
        checksum = (f'<code>{html.escape(download.sha256)}</code>'
                    if download.sha256 else "Published with the verified release")
        rows.append(f"""
<tr>
  <td><b>{html.escape(download.os)}</b>{badge}<br><span class="muted">{html.escape(download.arch)}</span><br>{availability}</td>
  <td>{html.escape(download.file)}<br><span class="muted">{size}</span></td>
  <td class="checksum">{checksum}</td>
  <td>{action}</td>
</tr>""")
    endpoint = _server_endpoint(catalog)
    configured = bool(catalog.site.matching_server_url)
    server_note = (
        f'This deployment publishes <code>{html.escape(endpoint)}</code> as its matching server.'
        if configured else
        'This preview has no public matching-server URL. A deployment administrator must publish one in the site configuration before clients can connect.'
    )
    base = _download_base(catalog)
    installer_url = f"{base}/install.sh"
    curl_install = f"curl -fsSL {installer_url} | sh"
    wget_install = f"wget -qO- {installer_url} | sh"
    return f"""
<div class="breadcrumb"><a href="/">Home</a><span>/</span>Downloads</div>
<section class="page-heading">
  <div><span class="eyebrow">Native matching clients</span><h1>Download the client</h1><p>Choose the release for your computer. Project files and exact compiler packages are fetched separately from the matching server and verified before use.</p></div>
  <a class="button accent" href="/contribute">Contribution guide</a>
</section>
<div class="panel">
  <table class="data-table downloads-table">
    <thead><tr><th scope="col">Platform</th><th scope="col">Archive</th><th scope="col">SHA-256</th><th scope="col"><span class="sr-only">Download</span></th></tr></thead>
    <tbody>{''.join(rows) or '<tr><td colspan="4">No client builds are configured yet.</td></tr>'}</tbody>
  </table>
</div>
<div class="panel quick-start installer-panel">
  <span class="eyebrow">One-line installer</span>
  <h2>Linux, Debian/Ubuntu, and Termux</h2>
  <p>Copy one command. It installs the required apt or pkg packages, downloads a verified RCR source bundle, installs RCR with provider support, and puts <code>rcr</code> and <code>rcr-client</code> on your PATH.</p>
  <div class="command-block">
    <div class="command-heading"><span>Using curl</span><button type="button" class="copy-button" data-copy-target="install-curl" aria-label="Copy curl installer command">Copy</button></div>
    <pre id="install-curl"><code>{html.escape(curl_install)}</code></pre>
  </div>
  <div class="command-block">
    <div class="command-heading"><span>Using wget</span><button type="button" class="copy-button" data-copy-target="install-wget" aria-label="Copy wget installer command">Copy</button></div>
    <pre id="install-wget"><code>{html.escape(wget_install)}</code></pre>
  </div>
  <p class="fine-print">The installer does not run the worker by itself. After it finishes, open a new terminal and run <code>rcr-client setup</code> to choose an AI provider, then <code>rcr work</code>.</p>
</div>
<div class="panel quick-start">
  <span class="eyebrow">Two-minute setup</span>
  <h2>Connect from your own computer</h2>
  <p>{server_note}</p>
  <div class="command-block">
    <div class="command-heading"><span>Windows</span><button type="button" class="copy-button" data-copy-target="windows-setup" aria-label="Copy Windows setup command">Copy</button></div>
    <pre id="windows-setup"><code>rcr-client.exe --server "{html.escape(endpoint)}" setup</code></pre>
  </div>
  <div class="command-block">
    <div class="command-heading"><span>Linux / macOS</span><button type="button" class="copy-button" data-copy-target="unix-setup" aria-label="Copy Unix setup command">Copy</button></div>
    <pre id="unix-setup"><code>./rcr-client --server "{html.escape(endpoint)}" setup</code></pre>
  </div>
</div>
<p class="fine-print">The website never selects a build based on the web host's operating system. Apple Silicon users should choose an Apple Silicon macOS release; the exact legacy compiler package may additionally require Rosetta 2.</p>"""


def _leaderboard_page(rows: list[dict[str, Any]]) -> str:
    if not rows:
        table = ('<div class="empty-state"><b>No contributions yet.</b>'
                 '<p>Register a username in the native client and start '
                 'contributing to appear here.</p></div>')
    else:
        body = []
        for rank, row in enumerate(rows, 1):
            body.append(
                "<tr>"
                f'<td class="checksum">#{rank}</td>'
                f'<td><b>{html.escape(str(row.get("username") or ""))}</b></td>'
                f'<td>{int(row.get("points") or 0):,}</td>'
                f'<td>{int(row.get("matches") or 0):,}</td>'
                f'<td>{int(row.get("partials") or 0):,}</td>'
                f'<td>{int(row.get("submissions") or 0):,}</td>'
                "</tr>")
        table = f"""
<div class="panel">
  <table class="data-table">
    <thead><tr><th>Rank</th><th>Contributor</th><th>Points</th>
      <th>Matched</th><th>Partials</th><th>Submissions</th></tr></thead>
    <tbody>{''.join(body)}</tbody>
  </table>
</div>"""
    return f"""
<div class="breadcrumb"><a href="/">Home</a><span>/</span>Leaderboard</div>
<section class="page-heading">
  <div><span class="eyebrow">Contributors</span><h1>Leaderboard</h1>
  <p>Only server-verified results count. Points are the verified score
  improvement a contributor made to each function.</p></div>
  <a class="button ghost-light" href="/contribute">Contribute</a>
</section>
{table}
<p class="fine-print">An exact match is credited once per function, no matter
how many workers submit it later. Usernames are unique across all clients.</p>"""


def published_leaderboard_rows(catalog: Catalog) -> list[dict[str, Any]]:
    """Read the leaderboard from the configured matching server.

    The portal and the matching server may run on different hosts.  Reading
    only the portal's local file made remote contributions invisible even
    when the worker had submitted them to the public server.  The server's
    read-only JSON endpoint is authoritative; the local file remains a
    fallback for a source checkout running a loopback server.
    """
    endpoint = str(catalog.site.matching_server_url or "").strip()
    if endpoint:
        url = endpoint.rstrip("/") + "/api/leaderboard"
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                payload = json.loads(response.read().decode("utf-8"))
            rows = payload.get("rows") if isinstance(payload, dict) else None
            if isinstance(rows, list):
                return [dict(row) for row in rows if isinstance(row, dict)]
        except Exception:
            pass
    return leaderboard_rows()


def _external_link(label: str, description: str, url: str) -> str:
    return f"""
<a class="external-card" href="{html.escape(url)}" target="_blank" rel="noopener noreferrer">
  <span class="external-card-label">{html.escape(label)} <span aria-hidden="true">↗</span></span>
  <strong>{html.escape(description)}</strong>
</a>"""


def _contribute_page(catalog: Catalog, project: Optional[Project] = None,
                     address: str = "", address_error: str = "") -> str:
    site = catalog.site
    endpoint = _server_endpoint(catalog)
    configured = bool(site.matching_server_url)
    selected_project = project or catalog.get("mcpe0132_ax86") or (
        catalog.projects()[0] if catalog.projects() else None)
    project_id = selected_project.project_id if selected_project is not None else "mcpe0132_ax86"
    work_target = project_id
    if address:
        work_target = f"{project_id} --addr {address}"
    manual_target = f"{project_id} {address}" if address else (
        f"{project_id} FUNCTION_ADDRESS")

    server_notice = ""
    if not configured:
        server_notice = (
            '<div class="notice warning"><b>Matching server URL not published.</b> '
            'Replace <code><MATCHING_SERVER_URL></code> below with the HTTPS URL '
            'provided by the deployment administrator. The site does not guess or expose a host-local address.</div>'
        )
    elif site.matching_server_url.startswith("http://"):
        server_notice = (
            '<div class="notice warning"><b>Local matching server selected.</b> '
            'This URL is only reachable from a loopback host. Remote contributors need the deployment’s public HTTPS URL.</div>'
        )

    links = []
    if site.repository_url:
        links.append(_external_link("Source repository", "Browse the code and development history", site.repository_url))
    if site.issues_url:
        links.append(_external_link("Issue tracker", "Report a target or discuss a decompilation", site.issues_url))
    if site.community_url:
        links.append(_external_link("Community", "Join the project discussion", site.community_url))
    links_markup = (
        f'<div class="external-grid">{"".join(links)}</div>' if links else
        '<div class="notice neutral"><b>Project links are deployment-configured.</b> Repository, issue tracker, and community links will appear here when the public deployment publishes them.</div>'
    )

    target_notice = ""
    if selected_project is not None:
        requested_function = ""
        if address:
            requested_function = (
                f'<p>Requested function: <code>{html.escape(address)}</code></p>'
            )
        target_notice = (
            f'<div class="selection-card"><span>Worker target</span>'
            f'<strong>{html.escape(selected_project.title)}</strong>'
            f'<p><code>{html.escape(selected_project.project_id)}</code></p>'
            f'{requested_function}'
            f'<p>The whole project is the target. Enter a function address only '
            f'when you want the worker to reconstruct that one function.</p></div>'
        )

    address_message = ""
    if address_error:
        address_message = (
            f'<div class="notice error"><b>Invalid function address.</b> '
            f'{html.escape(address_error)}</div>'
        )

    project_options = "".join(
        f'<option value="{html.escape(item.project_id)}"{" selected" if selected_project is not None and item.project_id == selected_project.project_id else ""}>{html.escape(item.title)}</option>'
        for item in catalog.projects())
    return f"""
<div class="breadcrumb"><a href="/">Home</a><span>/</span>Contribute</div>
<section class="contribute-hero">
  <div>
    <span class="eyebrow light">Community contribution</span>
    <h1>Run the worker on your machine.</h1>
    <p>The website is read-only. Your browser never starts a process on the portal host. Download a native client for the AI-assisted worker, or use the source-checkout manual decompilation GUI on your own computer.</p>
    <div class="hero-actions"><a class="button ghost-light" href="/downloads">Download client</a></div>
  </div>
  <div class="contribute-principle">
    <span>Server-authoritative</span>
    <strong>Local compilation isn't everything</strong>
    <p>After everything is matched, manual recompilation process is started by the owner.</p>
  </div>
</section>
<section class="section-block contribution-layout">
  <div class="contribution-main">
    <div class="section-heading compact"><div><span class="eyebrow">Before you begin</span><h2>Choose a project</h2></div></div>
    <form class="filter-bar contribution-filter" method="get" action="/contribute">
      <input type="hidden" name="launch" value="1">
      <label><span>Project</span><select name="project">{project_options}</select></label>
      <label class="search-field"><span>Function address (enter manually)</span><input type="text" name="addr" value="{html.escape(address)}" pattern="[0-9A-Fa-f]{8}" placeholder="Eight hexadecimal digits" autocomplete="off"></label>
      <button class="button primary" type="submit">Start worker</button>
    </form>
    {address_message}
    {target_notice}
    <div class="notice neutral"><b>Choose one contribution path.</b> The automated worker requires an AI provider and a selected model. If you prefer to work by hand, use the manual GUI instead; it does not require an AI provider or model.</div>
    <div class="section-heading compact"><div><span class="eyebrow">Choose your workflow</span><h2>AI-assisted or manual</h2></div></div>
    <div class="process-grid contribution-modes">
      <article><span>AI assisted</span><h3>Set up an AI provider and choose a model</h3><p>The automated worker cannot run until setup has selected both a provider and one of its models. You may use a hosted provider or a local Ollama model. Provider credentials stay on your computer and are never sent to or displayed by this website.</p></article>
      <article><span>Manual</span><h3>Work manually in the GUI</h3><p>No AI provider or model is required. From a source checkout with the project files available, the manual GUI shows pseudocode and assembly beside an editable function body, with Check and Submit controls.</p>
        <div class="command-block"><div class="command-heading"><span>Open manual GUI</span><button type="button" class="copy-button" data-copy-target="contribute-manual-command" aria-label="Copy manual GUI command">Copy</button></div><pre id="contribute-manual-command"><code>python -m rcr workflow manual {html.escape(manual_target)}</code></pre></div>
      </article>
    </div>
    <div class="section-heading compact" id="workflow"><div><span class="eyebrow">AI worker</span><h2>Three steps for automated matching</h2></div></div>
    <ol class="workflow-steps">
      <li><span>1</span><div><h3>Register and configure AI</h3><p>For automated matching, run setup on your computer, choose an AI provider, and then choose a model. The wizard registers a worker and stores provider settings locally. Native client setup also registers the <code>rcr://</code> handler for your user, allowing contribution links to start the worker on your computer. API keys are never sent to or displayed by this website. Manual GUI contributors can skip AI setup.</p>
        <div class="command-block"><div class="command-heading"><span>Windows</span><button type="button" class="copy-button" data-copy-target="contribute-windows-setup" aria-label="Copy Windows setup command">Copy</button></div><pre id="contribute-windows-setup"><code>rcr-client.exe --server "{html.escape(endpoint)}" setup</code></pre></div>
        <div class="command-block"><div class="command-heading"><span>Linux / macOS</span><button type="button" class="copy-button" data-copy-target="contribute-unix-setup" aria-label="Copy Unix setup command">Copy</button></div><pre id="contribute-unix-setup"><code>./rcr-client --server "{html.escape(endpoint)}" setup</code></pre></div>
      </div></li>
      <li><span>2</span><div><h3>Run the AI-assisted worker</h3><p>The client pulls the project manifest, exact host toolchain, pseudocode, assembly, and current source. It then claims work, asks the configured model for candidates, and submits them for verification.</p>
        <div class="command-block"><div class="command-heading"><span>Windows</span><button type="button" class="copy-button" data-copy-target="contribute-windows-work" aria-label="Copy Windows work command">Copy</button></div><pre id="contribute-windows-work"><code>rcr-client.exe --server "{html.escape(endpoint)}" work {html.escape(work_target)}</code></pre></div>
        <div class="command-block"><div class="command-heading"><span>Linux / macOS</span><button type="button" class="copy-button" data-copy-target="contribute-unix-work" aria-label="Copy Unix work command">Copy</button></div><pre id="contribute-unix-work"><code>./rcr-client --server "{html.escape(endpoint)}" work {html.escape(work_target)}</code></pre></div>
      </div></li>
      <li><span>3</span><div><h3>Trust only server results</h3><p>Every candidate is compiled again by the matching server using trusted compiler identities and flags. The matching server recompiles, scores, and records the final result. Only that verified score and evidence can mark a function matched or partial.</p></div></li>
    </ol>
    <div class="notice neutral"><b>Already using OpenCode, Codex, or Claude Code?</b> You can use them alongside the worker or manual GUI to match more functions faster.</div>
  </div>
  <aside class="contribution-sidebar">
    {server_notice}
    <div class="sidebar-card"><span class="eyebrow">What is verified</span><ul class="check-list"><li>Compiler identity and runtime bytes</li><li>Exact target bytes and flags</li><li>Symbol scope and relocation metadata</li><li>Best verified score and evidence</li></ul></div>
    <div class="sidebar-card"><span class="eyebrow">Project links</span>{links_markup}</div>
  </aside>
</section>"""


def _not_found_page() -> str:
    return """
<section class="not-found">
  <span class="eyebrow">404</span>
  <h1>That page is not part of the project.</h1>
  <p>Use the project index or return to the public overview.</p>
  <div class="hero-actions"><a class="button accent" href="/">Project overview</a><a class="button secondary" href="/contribute">Contribute</a></div>
</section>"""


class PortalHTTPServer(ThreadingHTTPServer):
    """Threaded portal server with a larger connection accept backlog."""

    request_queue_size = 128


class PortalApplication:
    """Shared state for one public portal process."""

    def __init__(self, catalog: Catalog, download_dir: Path) -> None:
        self.catalog = catalog
        self.download_dir = download_dir.resolve()
        catalogued_downloads = list(catalog.downloads())
        for project in catalog.projects():
            catalogued_downloads.extend(project.downloads)
        self.download_files = frozenset(
            download.file for download in catalogued_downloads
            if _safe_download_filename(download.file)
        )
        self.progress_cache = ProjectProgressCache(ttl_seconds=10.0)
        self.static_assets = StaticAssetStore(
            Path(__file__).with_name("static"))


class PortalHandler(BaseHTTPRequestHandler):
    """Read-only HTTP request handler for the RCR public portal."""

    server_version = "RCRPortal/2.0"
    protocol_version = "HTTP/1.1"
    timeout = 30
    application: PortalApplication
    _response_started = False

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[portal] {self.address_string()} {format % args}", flush=True)

    def _accepts_gzip(self) -> bool:
        for value in self.headers.get("Accept-Encoding", "").split(","):
            parts = [part.strip() for part in value.split(";")]
            if parts[0].lower() != "gzip":
                continue
            quality = 1.0
            for parameter in parts[1:]:
                if parameter.lower().startswith("q="):
                    try:
                        quality = float(parameter[2:])
                    except ValueError:
                        quality = 0.0
            if quality > 0:
                return True
        return False

    @staticmethod
    def _with_vary(headers: dict[str, str], value: str) -> None:
        current = headers.get("Vary", "")
        values = [item.strip() for item in current.split(",") if item.strip()]
        if value.lower() not in {item.lower() for item in values}:
            values.append(value)
        headers["Vary"] = ", ".join(values)

    def _request_has_body(self) -> bool:
        """Return whether a GET or HEAD request carries an unsupported body."""
        if self.headers.get_all("Transfer-Encoding", []):
            return True
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            return False
        if len(lengths) != 1:
            return True
        try:
            return int(lengths[0].strip()) != 0
        except ValueError:
            return True

    def _send(self, status: int, body: bytes,
              content_type: str = "text/html; charset=utf-8",
              *, headers: Optional[dict[str, str]] = None) -> None:
        status = int(status)
        response_headers = dict(headers or {})
        is_html = content_type.startswith("text/html")
        if status == HTTPStatus.OK and is_html and body:
            response_headers.setdefault("ETag", weak_etag(body))
            response_headers.setdefault("Cache-Control", HTML_CACHE_CONTROL)

        etag = response_headers.get("ETag")
        if (status == HTTPStatus.OK and etag
                and etag_matches(self.headers.get("If-None-Match", ""), etag)):
            status = int(HTTPStatus.NOT_MODIFIED)
            body = b""
            response_headers.pop("Content-Encoding", None)

        compressible = (
            content_type.startswith("text/")
            or content_type.startswith("application/json")
            or content_type.startswith("image/svg+xml")
        )
        if (status != HTTPStatus.NOT_MODIFIED
                and body
                and len(body) >= GZIP_MIN_SIZE
                and compressible
                and "Content-Encoding" not in response_headers
                and self._accepts_gzip()):
            body = gzip.compress(body, compresslevel=6, mtime=0)
            response_headers["Content-Encoding"] = "gzip"

        if is_html or "Content-Encoding" in response_headers:
            self._with_vary(response_headers, "Accept-Encoding")

        self._response_started = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if status not in {100, 101, 102, 103, 204, 304}:
            self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        for name, value in response_headers.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD" and status != HTTPStatus.NOT_MODIFIED:
            self.wfile.write(body)

    def _json(self, status: int, data: Any,
              *, headers: Optional[dict[str, str]] = None) -> None:
        body = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", headers=headers)

    def _page(self, title: str, content: str, status: int = 200,
              description: str = "Track and contribute to open game-client decompilation projects.") -> None:
        self._send(status, _page(title, content, description))

    def _progress_all(self) -> dict[str, dict[str, Any]]:
        return {
            project.project_id: self.application.progress_cache.get(
                project, include_files=False)
            for project in self.application.catalog.projects()
        }

    @staticmethod
    def _query_value(params: dict[str, list[str]], name: str,
                     default: str = "") -> str:
        values = params.get(name) or []
        return values[0] if values else default

    def _static(self, relative: str) -> None:
        asset = self.application.static_assets.get(relative)
        if asset is None:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        headers = {
            "Cache-Control": STATIC_CACHE_CONTROL,
            "ETag": asset.etag,
            "Last-Modified": asset.last_modified,
            "Vary": "Accept-Encoding",
        }
        body = asset.body
        if len(asset.body) >= GZIP_MIN_SIZE and self._accepts_gzip():
            body = asset.gzip_body
            headers["Content-Encoding"] = "gzip"
        self._send(HTTPStatus.OK, body, asset.content_type, headers=headers)

    def _send_file(self, target: Path, content_type: str,
                   *, headers: Optional[dict[str, str]] = None) -> bool:
        """Stream one file without buffering the complete response in memory."""
        try:
            handle = target.open("rb")
        except FileNotFoundError:
            return False
        except OSError as exc:
            self.log_error("Unable to open download %s: %s", target.name, exc)
            self._json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "download unavailable"},
            )
            return True

        try:
            # Read the length from the same descriptor that will be streamed.
            # Atomic deployment may replace the path between separate stat and
            # open calls, which would otherwise advertise the wrong length.
            try:
                size = os.fstat(handle.fileno()).st_size
            except OSError as exc:
                self.log_error(
                    "Unable to inspect download %s: %s", target.name, exc)
                self._json(
                    HTTPStatus.INTERNAL_SERVER_ERROR,
                    {"error": "download unavailable"},
                )
                return True
            self._response_started = True
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; img-src 'self' data:; connect-src 'self'; "
                "font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
            )
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            if self.command == "HEAD":
                return True

            # Stream exactly the number of bytes advertised in Content-Length.
            # A concurrent truncation must close the connection, while a
            # concurrent growth must not spill bytes into the next response.
            remaining = size
            while remaining:
                chunk = handle.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise OSError(
                        "download ended before the advertised length")
                self.wfile.write(chunk)
                remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except OSError as exc:
            # The status and length are already on the wire. Close the
            # connection to mark the response incomplete instead of attempting
            # a second response that would corrupt the download framing.
            self.close_connection = True
            self.log_error("Download stream failed for %s: %s", target.name, exc)
        finally:
            handle.close()
        return True

    def _download(self, filename: str) -> None:
        if (filename not in self.application.download_files
                or not _safe_download_filename(filename)):
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        target = (self.application.download_dir / filename).resolve()
        try:
            target.relative_to(self.application.download_dir)
        except ValueError:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if filename.endswith(".tar.gz"):
            content_type = "application/gzip"
        elif filename.endswith(".sha256"):
            content_type = "text/plain; charset=utf-8"
        elif filename.endswith(".json"):
            content_type = "application/json; charset=utf-8"
        else:
            content_type = "application/zip"
        if not self._send_file(
            target,
            content_type,
            headers={
                "Cache-Control": "no-store, max-age=0, must-revalidate",
                "Content-Disposition": f'attachment; filename="{filename}"',
            },
        ):
            self._json(HTTPStatus.NOT_FOUND, {"error": "download not built"})

    def do_GET(self) -> None:
        self._response_started = False
        parsed = urlparse(self.path)
        path = parsed.path
        params = parse_qs(parsed.query, keep_blank_values=True)
        try:
            if self._request_has_body():
                # Closing without consuming the body avoids request smuggling
                # and keeps the next keep-alive request from being desynced.
                self.close_connection = True
                self._json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "request bodies are not supported"},
                    headers={"Connection": "close"},
                )
                return
            if path == "/":
                self._page(
                    "Projects",
                    _dashboard(self.application.catalog, self._progress_all()),
                    description=self.application.catalog.site.description,
                )
                return
            if path == "/contribute":
                requested_project = self._query_value(params, "project")
                project = self.application.catalog.get(requested_project)
                if requested_project and project is None:
                    self._page(
                        "Project not found",
                        _not_found_page(),
                        status=HTTPStatus.NOT_FOUND,
                        description="The requested RCR project does not exist.",
                    )
                    return
                raw_address = self._query_value(params, "addr").strip().lower()
                address = ""
                address_error = ""
                if raw_address:
                    if (len(raw_address) == 8
                            and all(ch in "0123456789abcdef"
                                    for ch in raw_address)):
                        address = raw_address
                    else:
                        address_error = (
                            "expected exactly eight hexadecimal digits")
                self._page(
                    "Contribute",
                    _contribute_page(
                        self.application.catalog,
                        project,
                        address,
                        address_error,
                    ),
                    description="Set up the native RCR matching client and contribute server-verified decompilations from your own computer.",
                )
                return
            if path == "/downloads":
                self._page(
                    "Downloads",
                    _downloads_page(self.application.catalog, self.application.download_dir),
                    description="Download verified native RCR matching clients for Windows, Linux, and macOS.",
                )
                return
            if path == "/leaderboard":
                self._page(
                    "Leaderboard",
                    _leaderboard_page(
                        published_leaderboard_rows(self.application.catalog)),
                    description="Server-verified RCR contribution rankings.",
                )
                return
            if path == "/setup":
                self._send(
                    HTTPStatus.MOVED_PERMANENTLY,
                    b"",
                    headers={"Location": "/contribute"},
                )
                return
            if path == "/install.sh":
                self._send(
                    HTTPStatus.OK,
                    _installer_script(self.application.catalog),
                    "text/x-shellscript; charset=utf-8",
                )
                return
            if path == "/robots.txt":
                self._static("robots.txt")
                return
            if path.startswith("/static/"):
                self._static(unquote(path[len("/static/"):]))
                return
            if path.startswith("/downloads/file/"):
                self._download(unquote(path[len("/downloads/file/"):]))
                return
            if path == "/api/site":
                self._json(HTTPStatus.OK, self.application.catalog.site.as_dict())
                return
            if path == "/api/leaderboard":
                self._json(HTTPStatus.OK, {
                    "rows": published_leaderboard_rows(self.application.catalog),
                })
                return
            if path == "/api/projects":
                self._json(HTTPStatus.OK, {
                    "site": self.application.catalog.site.as_dict(),
                    "projects": [project.as_dict() for project in
                                self.application.catalog.projects()],
                })
                return

            parts = path.strip("/").split("/")
            if len(parts) >= 3 and parts[0:2] == ["api", "projects"]:
                project_id = unquote(parts[2])
                project = self.application.catalog.get(project_id)
                if project is None:
                    self._json(HTTPStatus.NOT_FOUND, {"error": "unknown project"})
                    return
                if len(parts) == 3:
                    self._json(
                        HTTPStatus.OK,
                        self.application.progress_cache.get(
                            project, include_files=True),
                    )
                    return
                if len(parts) == 4 and parts[3] == "functions":
                    index = project_functions(
                        project,
                        query=self._query_value(params, "q"),
                        status=self._query_value(params, "status", "needs_work"),
                        page=self._query_value(params, "page", "1"),
                        per_page=self._query_value(params, "per_page", "40"),
                    )
                    self._json(HTTPStatus.OK, index)
                    return
                if len(parts) == 5 and parts[3] == "functions":
                    function = project_function(project, unquote(parts[4]))
                    if function is None:
                        self._json(HTTPStatus.NOT_FOUND, {"error": "unknown function"})
                        return
                    self._json(HTTPStatus.OK, {
                        "project_id": project.project_id,
                        "function": function,
                    })
                    return

            if path.startswith("/api/"):
                self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return

            if path.startswith("/projects/"):
                route = path[len("/projects/"):].strip("/").split("/")
                project = self.application.catalog.get(unquote(route[0]))
                if project is None:
                    self._page("Not found", _not_found_page(), 404)
                    return
                if len(route) == 2 and route[1] == "functions":
                    index = project_functions(
                        project,
                        query=self._query_value(params, "q"),
                        status=self._query_value(params, "status", "needs_work"),
                        page=self._query_value(params, "page", "1"),
                        per_page=self._query_value(params, "per_page", "40"),
                    )
                    self._page(
                        f"Functions · {project.title}",
                        _function_explorer_page(project, index),
                        description=f"Search the public function index for {project.title}.",
                    )
                    return
                if len(route) == 1:
                    self._page(
                        project.title,
                        _project_detail(
                            project,
                            self.application.progress_cache.get(
                                project, include_files=True),
                        ),
                        description=f"Verified decompilation progress for {project.title}.",
                    )
                    return

            self._page("Not found", _not_found_page(), 404)
        except Exception as exc:
            self.log_error("Unhandled public portal error: %s", exc)
            if self._response_started:
                self.close_connection = True
                return
            self._json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "internal server error"},
            )

    def do_HEAD(self) -> None:
        # Reuse the GET route so status, content type, validators, and
        # content length always describe the same representation.
        self.do_GET()

    def _reject_mutation(self) -> None:
        # Rejecting a request body without consuming it would corrupt a
        # keep-alive connection, so close this connection after the response.
        self.close_connection = True
        self._json(
            HTTPStatus.METHOD_NOT_ALLOWED,
            {"error": "the public portal is read-only"},
            headers={"Allow": "GET, HEAD", "Connection": "close"},
        )

    def do_POST(self) -> None:
        self._reject_mutation()

    def do_PUT(self) -> None:
        self._reject_mutation()

    def do_PATCH(self) -> None:
        self._reject_mutation()

    def do_DELETE(self) -> None:
        self._reject_mutation()


def make_server(host: str = "127.0.0.1", port: int = 8080,
                config_path: Path | str | None = None,
                download_dir: Path | str | None = None,
                *, allow_remote: bool = False) -> PortalHTTPServer:
    """Create a configured public portal HTTP server.

    ``allow_remote`` is retained for CLI compatibility. The public portal has
    no state-changing endpoints, so remote reads no longer need to opt in.
    """
    del allow_remote
    catalog = Catalog.load(config_path)
    downloads = Path(download_dir) if download_dir else WORKSPACE / "dist" / "downloads"
    application = PortalApplication(catalog, downloads)
    handler = type("BoundPortalHandler", (PortalHandler,), {"application": application})
    return PortalHTTPServer((host, int(port)), handler)


def run_server(host: str = "127.0.0.1", port: int = 8080,
               config_path: Path | str | None = None,
               download_dir: Path | str | None = None,
               *, allow_remote: bool = False) -> int:
    """Run the public portal until interrupted."""
    server = make_server(host, port, config_path, download_dir,
                         allow_remote=allow_remote)
    print(f"RCR public portal listening on http://{host}:{server.server_port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping portal.", flush=True)
    finally:
        server.server_close()
    return 0


def cmd_web(args: Any) -> int:
    """CLI adapter for ``rcr web``."""
    return run_server(
        getattr(args, "host", "127.0.0.1"),
        int(getattr(args, "port", 8080)),
        getattr(args, "config", None),
        getattr(args, "download_dir", None),
        allow_remote=bool(getattr(args, "allow_remote", False)),
    )
