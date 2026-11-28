"""The alignment report.

One self-contained HTML file: the data is embedded as JSON and drawn with a
little vanilla JavaScript, so the report opens from the filesystem with no
server and no build step.

What it has to answer
---------------------
  * how much of the binary is accounted for by reference source
  * which files, classes and modules are covered
  * what is left over, and what evidence exists for each leftover function
  * where the reference source disagrees with the binary
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .util import client_dir, loads, out_dir

# The band names, in the order the page numbers them. The order matters:
# the page maps a band to an index with BAND_NAMES[row[2]], and the
# residual band has to be zero so that the page can find the residual
# functions with a single comparison.
BAND_NAMES = ("residual", "file", "candidate", "auto", "binary")
BAND_CODES = {name: index for index, name in enumerate(BAND_NAMES)}

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>rcr alignment report - __TITLE__</title>
<style>
:root {
  --bg: #12151b; --panel: #1a1f28; --line: #2a3140; --ink: #e6e9ef;
  --dim: #97a1b3; --auto: #4ec9a4; --cand: #e8b563; --resid: #e87b7b;
  --file: #7aa2f7; --accent: #7aa2f7; --binary: #bb9af7;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
       font: 13px/1.5 ui-monospace, "Cascadia Mono", Consolas, monospace; }
header { padding: 18px 24px; border-bottom: 1px solid var(--line);
         background: var(--panel); position: sticky; top: 0; z-index: 5; }
h1 { margin: 0 0 4px; font-size: 17px; font-weight: 600; letter-spacing: .3px; }
.sub { color: var(--dim); font-size: 12px; }
nav { display: flex; gap: 4px; padding: 10px 24px; border-bottom: 1px solid var(--line);
      background: var(--panel); position: sticky; top: 63px; z-index: 4; flex-wrap: wrap; }
nav button { background: transparent; border: 1px solid var(--line); color: var(--dim);
             padding: 5px 12px; border-radius: 4px; cursor: pointer; font: inherit; }
nav button.on { background: var(--accent); border-color: var(--accent); color: #10131a; }
main { padding: 20px 24px 60px; }
.cards { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
        padding: 12px 16px; min-width: 150px; }
.card .n { font-size: 22px; font-weight: 600; }
.card .k { color: var(--dim); font-size: 11px; text-transform: uppercase;
           letter-spacing: .6px; }
.bar { height: 8px; border-radius: 4px; overflow: hidden; display: flex;
       background: var(--line); margin: 8px 0 4px; }
.bar i { display: block; height: 100%; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: 5px 10px; border-bottom: 1px solid var(--line);
         white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
th { color: var(--dim); font-weight: 500; position: sticky; top: 0;
     background: var(--panel); font-size: 11px; text-transform: uppercase; }
td.num { text-align: right; }
input[type=search] { background: var(--bg); border: 1px solid var(--line); color: var(--ink);
                     padding: 6px 10px; border-radius: 4px; font: inherit; width: 320px; }
.pill { padding: 1px 7px; border-radius: 10px; font-size: 11px; }
.pill.auto { background: rgba(78,201,164,.16); color: var(--auto); }
.pill.candidate { background: rgba(232,181,99,.16); color: var(--cand); }
.pill.file { background: rgba(122,162,247,.16); color: var(--file); }
.pill.residual { background: rgba(232,123,123,.16); color: var(--resid); }
.pill.binary { background: rgba(187,154,247,.16); color: var(--binary); }
.pill.owner { background: rgba(150,160,180,.14); color: var(--dim); }
.pill.owner.game { background: rgba(232,123,123,.14); color: var(--resid); }
.pill.owner.library { background: rgba(187,154,247,.16); color: var(--binary); }
.dim { color: var(--dim); }
.grow { width: 100%; }
.sym { color: var(--accent); }
.mono { font-size: 12px; }
tr.click { cursor: pointer; }
tr.click:hover td { background: #202634; }
details { background: var(--panel); border: 1px solid var(--line); border-radius: 6px;
          padding: 12px 16px; margin-bottom: 10px; }
summary { cursor: pointer; color: var(--accent); }
pre { white-space: pre-wrap; word-break: break-word; margin: 6px 0 0; }
.hidden { display: none; }
</style>
</head>
<body>
<header>
  <h1>rcr alignment report &mdash; __TITLE__</h1>
  <div class="sub" id="subtitle"></div>
</header>
<nav id="tabs"></nav>
<main id="main"></main>
<script id="data" type="application/json">__DATA__</script>
<script id="files" type="application/json">__FILES__</script>
<script id="modules" type="application/json">__MODULES__</script>
<script id="classes" type="application/json">__CLASSES__</script>
<script id="unused" type="application/json">__UNUSED__</script>
<script id="functions" type="application/json">__FUNCTIONS__</script>
<script>
const D = JSON.parse(document.getElementById('data').textContent);
D.files = JSON.parse(document.getElementById('files').textContent);
D.modules = JSON.parse(document.getElementById('modules').textContent);
D.classes = JSON.parse(document.getElementById('classes').textContent);
D.source_unused = JSON.parse(document.getElementById('unused').textContent);

// The function list is by far the biggest part of this file, so it is
// parsed only when a tab that needs it is opened.
let FN = null;
function fnRows() {
  if (!FN) FN = JSON.parse(document.getElementById('functions').textContent);
  return FN;
}

// A function row is:
//   0 address, 1 size, 2 band, 3 confidence, 4 path index,
//   5 symbol, 6 class, 7 line, 8 evidence, 9 owner, 10 owner tier
const F_ADDR = 0, F_SIZE = 1, F_BAND = 2, F_CONF = 3, F_PATH = 4,
      F_SYM = 5, F_CLS = 6, F_LINE = 7, F_EV = 8, F_OWNER = 9, F_TIER = 10;
const BAND_NAMES = ['residual', 'file', 'candidate', 'auto', 'binary'];
const F_BAND_RESIDUAL = 0;
const ownerName = (row) => D.owner_names[row[F_OWNER]] || '';

const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const pct = (a, b) => b ? (100 * a / b).toFixed(1) + '%' : '0%';
const pathOf = (row) => row[F_PATH] >= 0 ? (D.paths[row[F_PATH]] || '') : '';

const TABS = [
  ['overview', 'Overview'],
  ['ownership', 'Ownership'],
  ['modules', 'Modules'],
  ['files', 'Files'],
  ['classes', 'Classes'],
  ['functions', 'Functions'],
  ['residual', 'Residual work'],
  ['source', 'Unused source'],
];

function tabs() {
  const nav = document.getElementById('tabs');
  TABS.forEach(([key, label], i) => {
    const b = el('button', i === 0 ? 'on' : '', label);
    b.onclick = () => {
      [...nav.children].forEach(c => c.className = '');
      b.className = 'on';
      show(key);
    };
    nav.appendChild(b);
  });
}

function show(key) {
  const main = document.getElementById('main');
  main.innerHTML = '';
  ({overview, ownership, modules, files, classes, functions, residual,
    source}[key] || overview)();
}

function card(n, k, color) {
  const c = el('div', 'card');
  const num = el('div', 'n', n);
  if (color) num.style.color = color;
  c.appendChild(num);
  c.appendChild(el('div', 'k', k));
  return c;
}

function overview() {
  const main = document.getElementById('main');
  const s = D.summary;
  const cards = el('div', 'cards');
  cards.appendChild(card(s.functions.toLocaleString(), 'functions'));
  cards.appendChild(card(s.code.toLocaleString(), 'code functions'));
  cards.appendChild(card(s.auto.toLocaleString(), 'auto aligned', 'var(--auto)'));
  cards.appendChild(card(s.candidate.toLocaleString(), 'candidates', 'var(--cand)'));
  cards.appendChild(card(s.file.toLocaleString(), 'file known', 'var(--file)'));
  cards.appendChild(card(s.binary.toLocaleString(), 'binary named', 'var(--binary)'));
  cards.appendChild(card(s.residual.toLocaleString(), 'residual', 'var(--resid)'));
  if (s.game_residual !== undefined || s.library_residual !== undefined) {
    cards.appendChild(card((s.game_residual || 0).toLocaleString(),
                           'game residual', 'var(--resid)'));
    cards.appendChild(card((s.library_residual || 0).toLocaleString(),
                           'library residual', 'var(--binary)'));
  }
  cards.appendChild(card(pct(s.auto + s.candidate + s.file + s.binary, s.functions),
                          'accounted for'));
  main.appendChild(cards);

  const bar = el('div', 'bar');
  const total = Math.max(1, s.functions);
  const BAND_COLOR = {auto: 'var(--auto)', candidate: 'var(--cand)',
                      file: 'var(--file)', binary: 'var(--binary)',
                      residual: 'var(--resid)'};
  [['auto', s.auto], ['candidate', s.candidate], ['file', s.file],
   ['binary', s.binary], ['residual', s.residual]]
    .forEach(([k, v]) => {
      const i = el('i');
      i.style.width = (100 * v / total) + '%';
      i.style.background = BAND_COLOR[k];
      i.title = k + ': ' + v;
      bar.appendChild(i);
    });
  main.appendChild(bar);

  const table = el('table');
  const head = el('tr');
  ['Metric', 'Value'].forEach(h => head.appendChild(el('th', '', h)));
  table.appendChild(head);
  const rows = [
    ['Image', D.meta.exe || D.meta.kind || 'unknown'],
    ['Image path', D.meta.exe_path || 'unknown'],
    ['Image size', (D.meta.exe_size || 0).toLocaleString() + ' bytes'],
    ['SHA-256', D.meta.exe_sha256 || 'unknown'],
    ['Architecture', D.meta.arch],
    ['Image base', '0x' + (D.meta.base || 0).toString(16)],
    ['Code size', (D.meta.text_bytes || 0).toLocaleString() + ' bytes'],
    ['Link-time code generation', D.meta.ltcg || 'unknown'],
    ['Rich header toolsets', (D.meta.rich || []).map(r =>
        r.build + ' x' + r.count).join(', ') || 'none'],
    ['PDB path', D.meta.pdb || 'none'],
    ['RTTI classes recovered', (D.meta.classes || 0).toLocaleString()],
    ['Source files indexed', (D.meta.source_files || 0).toLocaleString()],
    ['Source symbols indexed', (D.meta.source_symbols || 0).toLocaleString()],
    ['String literals indexed', (D.meta.source_literals || 0).toLocaleString()],
    ['Code bytes', (D.summary.code_bytes || 0).toLocaleString() + ' bytes'],
    ['Code bytes accounted for',
      pct(D.summary.auto_bytes + D.summary.candidate_bytes +
          D.summary.file_bytes + D.summary.binary_bytes,
          D.summary.code_bytes)],
    ['Analysis time', (D.meta.seconds || 0) + ' s'],
  ];
  rows.forEach(([k, v]) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', k));
    tr.appendChild(el('td', 'dim', String(v)));
    table.appendChild(tr);
  });
  main.appendChild(table);

  // What was found in .text, and what of it is real code.
  const kinds = D.summary.kinds || {};
  const kindBytes = D.summary.kind_bytes || {};
  const h = el('h3', '', 'What the splitter found');
  main.appendChild(h);
  const t2 = el('table');
  const hd = el('tr');
  ['Kind', 'Count', 'Bytes', 'What it is'].forEach(x => hd.appendChild(el('th', '', x)));
  t2.appendChild(hd);
  const KIND_NOTES = {
    code: "Roblox's own logic. The work.",
    eh: 'Exception-handling funclets. Generated.',
    gen: 'Security-cookie handlers. Generated.',
    adjustor: 'This-pointer fixups. Generated.',
    thunk: 'Import thunks. Generated.',
    bad: 'Data islands. Not code.',
  };
  Object.entries(kinds).sort((a, b) => b[1] - a[1]).forEach(([kind, count]) => {
    const tr = el('tr');
    tr.appendChild(el('td', '', kind));
    tr.appendChild(el('td', 'num', count.toLocaleString()));
    tr.appendChild(el('td', 'num', (kindBytes[kind] || 0).toLocaleString()));
    tr.appendChild(el('td', 'dim', KIND_NOTES[kind] || ''));
    t2.appendChild(tr);
  });
  main.appendChild(t2);

  if (D.meta.evidence) {
    const evidenceHead = el('h3', '', 'Recovered evidence');
    main.appendChild(evidenceHead);
    const evidenceTable = el('table');
    const evidenceRow = el('tr');
    ['Kind', 'Count'].forEach(x => evidenceRow.appendChild(el('th', '', x)));
    evidenceTable.appendChild(evidenceRow);
    Object.entries(D.meta.evidence).forEach(([k, v]) => {
      const tr = el('tr');
      tr.appendChild(el('td', '', k.replace(/_/g, ' ')));
      tr.appendChild(el('td', 'num', v.toLocaleString()));
      evidenceTable.appendChild(tr);
    });
    main.appendChild(evidenceTable);
  }
}

// The owner of a function: the game, or a third-party library.  The
// residual list is only useful if it says which kind of work each
// function needs, so the owner is broken out here in full.
function ownership() {
  const main = document.getElementById('main');
  main.appendChild(el('div', 'sub',
    'Who wrote each function.  The game is the work that matters; a ' +
    'library function that is still residual is the part of the library ' +
    'that Mojang changed, and is a different job from the game itself. ' +
    'A function with no library evidence at all is counted as the ' +
    'code of the game itself, because that is where the work has ' +
    'to start.'));

  const cards = el('div', 'cards');
  const game = D.owners.filter(r => r.kind !== 'library');
  const library = D.owners.filter(r => r.kind === 'library');
  const sum = (rows, key) => rows.reduce((total, r) => total + (r[key] || 0), 0);
  cards.appendChild(card(sum(game, 'residual').toLocaleString(),
                         'game residual', 'var(--resid)'));
  cards.appendChild(card(sum(library, 'residual').toLocaleString(),
                         'library residual', 'var(--binary)'));
  cards.appendChild(card(sum(D.owners, 'functions').toLocaleString(),
                         'functions classified'));
  main.appendChild(cards);

  tableView(D.owners, [
    {title: 'Owner', get: r => el('span', 'sym', r.owner)},
    {title: 'Kind', get: r => r.kind === 'library' ? 'library' : 'game'},
    {title: 'Functions', num: true, get: r => (r.functions || 0).toLocaleString()},
    {title: 'Exact', num: true, get: r => (r.exact || 0).toLocaleString()},
    {title: 'Likely', num: true, get: r => (r.likely || 0).toLocaleString()},
    {title: 'Auto', num: true, get: r => (r.auto || 0).toLocaleString()},
    {title: 'Candidate', num: true, get: r => (r.candidate || 0).toLocaleString()},
    {title: 'File', num: true, get: r => (r.file || 0).toLocaleString()},
    {title: 'Binary', num: true, get: r => (r.binary || 0).toLocaleString()},
    {title: 'Residual', num: true, get: r => (r.residual || 0).toLocaleString()},
  ], (r, n) => (r.owner + ' ' + r.kind).toLowerCase().includes(n));
}

function tableView(rows, columns, filterFn) {
  const main = document.getElementById('main');
  const search = el('input');
  search.type = 'search';
  search.placeholder = 'filter...';
  main.appendChild(search);
  const table = el('table');
  const thead = el('tr');
  columns.forEach(c => thead.appendChild(el('th', c.num ? 'num' : '', c.title)));
  table.appendChild(thead);
  const tbody = el('tbody');
  table.appendChild(tbody);
  main.appendChild(table);
  const render = () => {
    const needle = search.value.toLowerCase();
    tbody.innerHTML = '';
    for (const row of rows) {
      if (needle && !filterFn(row, needle)) continue;
      const tr = el('tr');
      columns.forEach(c => {
        const td = el('td', c.num ? 'num' : '');
        const v = c.get(row);
        if (v instanceof Node) td.appendChild(v); else td.textContent = v;
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    }
  };
  search.oninput = render;
  render();
}

function modules() {
  tableView(D.modules, [
    {title: 'Tree', get: r => r.tree},
    {title: 'Module', get: r => el('span', 'sym', r.module)},
    {title: 'Files', num: true, get: r => r.files},
    {title: 'Aligned', num: true, get: r => r.aligned},
    {title: 'Auto', num: true, get: r => r.auto},
    {title: 'Bytes', num: true, get: r => r.bytes.toLocaleString()},
    {title: 'Source lines', num: true, get: r => (r.source_lines || 0).toLocaleString()},
  ], (r, n) => (r.tree + ' ' + r.module).toLowerCase().includes(n));
}

function files() {
  tableView(D.files, [
    {title: 'Tree', get: r => r.tree},
    {title: 'File', get: r => el('span', 'sym', r.rel)},
    {title: 'Accounted', num: true, get: r => r.aligned},
    {title: 'Auto', num: true, get: r => r.auto},
    {title: 'Candidate', num: true, get: r => r.candidate || 0},
    {title: 'File only', num: true, get: r => r.file || 0},
    {title: 'Bytes', num: true, get: r => r.bytes.toLocaleString()},
    {title: 'Source lines', num: true, get: r => (r.source_lines || 0).toLocaleString()},
  ], (r, n) => (r.tree + ' ' + r.rel).toLowerCase().includes(n));
}

function classes() {
  tableView(D.classes, [
    {title: 'Class', get: r => el('span', 'sym', r.cls)},
    {title: 'Aligned', num: true, get: r => r.aligned},
    {title: 'Auto', num: true, get: r => r.auto},
    {title: 'Binary', num: true, get: r => r.binary || 0},
    {title: 'Bytes', num: true, get: r => r.bytes.toLocaleString()},
  ], (r, n) => r.cls.toLowerCase().includes(n));
}

function searchText(row) {
  return (row[F_ADDR] + ' ' + pathOf(row) + ' ' + (row[F_SYM] || '') + ' ' +
          (row[F_CLS] || '') + ' ' + ownerName(row) + ' ' +
          (row[F_EV] || []).join(' ')).toLowerCase();
}

// The owner of a function as a small pill.  A function nobody can
// place is shown as unknown rather than as nothing, because "nothing
// here" and "we did not find out" are different answers.
function ownerCell(row) {
  const name = ownerName(row);
  const kind = (name === '(the game)' || name === '(not a library)')
    ? 'game' : 'library';
  return el('span', 'pill owner ' + kind, name || 'unknown');
}

function functions() {
  const main = document.getElementById('main');
  const rows = fnRows();
  const search = el('input');
  search.type = 'search';
  search.placeholder = 'filter by address, file, class or string...';
  main.appendChild(search);
  const table = el('table');
  const thead = el('tr');
  ['Address', 'Size', 'Band', 'Conf', 'Source', 'Symbol', 'Class',
   'Line', 'Owner', 'Evidence']
    .forEach((h, i) => thead.appendChild(el('th',
      (i === 1 || i === 3) ? 'num' : '', h)));
  table.appendChild(thead);
  const tbody = el('tbody');
  table.appendChild(tbody);
  main.appendChild(table);

  const render = () => {
    const needle = search.value.toLowerCase();
    tbody.innerHTML = '';
    let shown = 0;
    for (const row of rows) {
      if (needle && !searchText(row).includes(needle)) continue;
      if (shown++ > 4000) break;
      const bandName = BAND_NAMES[row[F_BAND]];
      const tr = el('tr');
      tr.appendChild(el('td', '', row[F_ADDR]));
      tr.appendChild(el('td', 'num', row[F_SIZE]));
      const band = el('td');
      band.appendChild(el('span', 'pill ' + bandName, bandName));
      tr.appendChild(band);
      tr.appendChild(el('td', 'num', row[F_CONF].toFixed(2)));
      tr.appendChild(el('td', 'sym', pathOf(row)));
      tr.appendChild(el('td', '', row[F_SYM] || ''));
      tr.appendChild(el('td', '', row[F_CLS] || ''));
      tr.appendChild(el('td', 'num', row[F_LINE] || ''));
      const owner = el('td');
      owner.appendChild(ownerCell(row));
      tr.appendChild(owner);
      tr.appendChild(el('td', 'dim', (row[F_EV] || []).join(' | ')));
      tbody.appendChild(tr);
    }
    if (shown > 4000) {
      const tr = el('tr');
      const td = el('td', 'dim', '... more rows; narrow the filter');
      td.colSpan = 10;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  };
  search.oninput = render;
  render();
}

function residual() {
  const main = document.getElementById('main');
  main.appendChild(el('div', 'sub',
    'The functions in the binary that no reference source accounts for. ' +
    'Each one carries whatever evidence was recovered, which is the ' +
    'starting point for reconstructing it.'));
  const rows = fnRows().filter(r => r[F_BAND] === F_BAND_RESIDUAL);
  const search = el('input');
  search.type = 'search';
  search.placeholder = 'filter by address, owner or evidence...';
  main.appendChild(search);
  const table = el('table');
  const thead = el('tr');
  ['Address', 'Size', 'Owner', 'Evidence'].forEach((h, i) =>
    thead.appendChild(el('th', i === 1 ? 'num' : '', h)));
  table.appendChild(thead);
  const tbody = el('tbody');
  table.appendChild(tbody);
  main.appendChild(table);
  const render = () => {
    const needle = search.value.toLowerCase();
    tbody.innerHTML = '';
    let shown = 0;
    for (const row of rows) {
      if (needle && !searchText(row).includes(needle)) continue;
      if (shown++ > 4000) break;
      const tr = el('tr');
      tr.appendChild(el('td', '', row[F_ADDR]));
      tr.appendChild(el('td', 'num', row[F_SIZE]));
      const owner = el('td');
      owner.appendChild(ownerCell(row));
      tr.appendChild(owner);
      tr.appendChild(el('td', 'dim', (row[F_EV] || []).join(' | ')));
      tbody.appendChild(tr);
    }
    if (shown > 4000) {
      const tr = el('tr');
      const td = el('td', 'dim', '... more rows; narrow the filter');
      td.colSpan = 4;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  };
  search.oninput = render;
  render();
}

function source() {
  const main = el('div');
  main.appendChild(el('div', 'sub',
    'Reference source that no binary function was aligned to. ' +
    'A file here is either not in this build, or was changed after it was built.'));
  const table = el('table');
  const thead = el('tr');
  ['Tree', 'File', 'Lines', 'Symbols'].forEach((h, i) =>
    thead.appendChild(el('th', i > 1 ? 'num' : '', h)));
  table.appendChild(thead);
  const tbody = el('tbody');
  table.appendChild(tbody);
  main.appendChild(table);
  D.source_unused.forEach(r => {
    const tr = el('tr');
    tr.appendChild(el('td', '', r.tree));
    tr.appendChild(el('td', 'sym', r.rel));
    tr.appendChild(el('td', 'num', r.lines.toLocaleString()));
    tr.appendChild(el('td', 'num', r.symbols.toLocaleString()));
    tbody.appendChild(tr);
  });
  document.getElementById('main').appendChild(main);
}

document.getElementById('subtitle').textContent = D.subtitle;
tabs();
show('overview');
</script>
</body>
</html>
"""


def _rows(conn: Any, sql: str, params: tuple = ()) -> list[Any]:
    return list(conn.execute(sql, params))


def build_data(conn: Any, name: str) -> dict[str, Any]:
    """Gather everything the report shows."""
    from .store import get_json

    meta = get_json(conn, "meta", {}) or {}
    subtitle = "%s" % name

    # Which binary this is, and where it came from.
    client = _rows(conn, "SELECT exe, exe_path, size, sha256 FROM clients "
                          "WHERE name = ?", (name,))
    if client:
        row = client[0]
        meta["exe"] = row["exe"]
        meta["exe_path"] = row["exe_path"]
        meta["exe_size"] = int(row["size"] or 0)
        meta["exe_sha256"] = row["sha256"]
    else:
        meta["exe"] = ""

    kinds: dict[str, int] = {}
    kind_bytes: dict[str, int] = {}
    for row in _rows(conn,
                     "SELECT kind, COUNT(*) n, SUM(size) b FROM funcs "
                     "GROUP BY kind"):
        kinds[row["kind"]] = int(row["n"])
        kind_bytes[row["kind"]] = int(row["b"] or 0)

    # Preload the size map for all code functions. This is used later when
    # building the per-function detail rows so we do not have to JOIN
    # funcs inside the hot loop.
    size_map: dict[str, int] = {}
    for row in _rows(conn, "SELECT addr, size FROM funcs WHERE kind = 'code'"):
        size_map[row["addr"]] = int(row["size"] or 0)

    # Only real code is aligned: the exception-handling funclets, the
    # security-cookie handlers, the this-pointer adjustors, the import
    # thunks and the data islands are all generated, and they have no
    # counterpart in the source.
    #
    # Counts come from the alignments table directly (fast with the
    # align_band index). The aligner writes one row per code function,
    # so the residual band is already present in the data.
    bands: dict[str, int] = {"auto": 0, "candidate": 0, "file": 0,
                             "binary": 0, "residual": 0}
    band_bytes: dict[str, int] = {"auto": 0, "candidate": 0, "file": 0,
                                  "binary": 0, "residual": 0}
    for row in _rows(conn,
                     "SELECT band, COUNT(*) n FROM alignments "
                     "WHERE band IS NOT NULL GROUP BY band"):
        bands[row["band"]] = int(row["n"])
    # Byte counts come from the size map we built above.
    for row in _rows(conn,
                     "SELECT band, addr FROM alignments "
                     "WHERE band IS NOT NULL"):
        sz = size_map.get(row["addr"], 0)
        band_bytes[row["band"]] += sz

    total = kinds.get("code", 0)
    code_bytes = kind_bytes.get("code", 0)

    # Who wrote each function: the game, or a third-party library.  The
    # residual list is only useful if it says what kind of work each
    # function needs, so the owner is carried into the function rows and
    # the totals are broken down by owner.
    owner_names: list[str] = []
    owner_index: dict[tuple[str, str], int] = {}

    def owner_label(name: str, kind: str) -> str:
        """The name to show for an owner.

        A function with no library evidence is not known to be the
        game's, only known not to be a library's, so it says so.
        """
        if name:
            return name
        if kind == "game":
            return "(the game)"
        return "(not a library)"

    def owner_id(name: str, kind: str) -> int:
        key = (kind, name)
        found = owner_index.get(key)
        if found is None:
            found = len(owner_names)
            owner_names.append(owner_label(name, kind))
            owner_index[key] = found
        return found

    ownership: dict[str, dict[str, Any]] = {}
    for row in _rows(conn,
                     "SELECT o.owner, o.kind, o.tier, a.band, COUNT(*) n "
                     "FROM ownership o JOIN alignments a ON a.addr = o.addr "
                     "GROUP BY o.owner, o.kind, o.tier, a.band"):
        name = row["owner"] or ""
        key = "%s/%s" % (row["kind"], name or "-")
        entry = ownership.setdefault(key, {
            "owner": owner_label(name, row["kind"]), "kind": row["kind"],
            "functions": 0, "exact": 0, "likely": 0,
            "auto": 0, "candidate": 0, "file": 0, "binary": 0, "residual": 0,
        })
        entry["functions"] += int(row["n"])
        entry[row["band"] or "residual"] += int(row["n"])
        if row["tier"] == "exact":
            entry["exact"] += int(row["n"])
        elif row["tier"] == "likely":
            entry["likely"] += int(row["n"])
    owner_rows = sorted(ownership.values(),
                        key=lambda item: -item["residual"])

    game_residual = sum(item["residual"] for item in owner_rows
                        if item["kind"] != "library")
    library_residual = sum(item["residual"] for item in owner_rows
                           if item["kind"] == "library")

    summary = {
        "functions": total,
        "code": kinds.get("code", 0),
        "code_bytes": code_bytes,
        "auto": bands["auto"],
        "candidate": bands["candidate"],
        "file": bands["file"],
        "binary": bands["binary"],
        "residual": bands["residual"],
        "auto_bytes": band_bytes["auto"],
        "candidate_bytes": band_bytes["candidate"],
        "file_bytes": band_bytes["file"],
        "binary_bytes": band_bytes["binary"],
        "residual_bytes": band_bytes["residual"],
        "game_residual": game_residual,
        "library_residual": library_residual,
        "kinds": kinds,
        "kind_bytes": kind_bytes,
    }

    # The owner of every function, by address, so the function rows can
    # carry it.
    owner_by_addr: dict[str, tuple[int, str]] = {}
    for row in _rows(conn, "SELECT addr, owner, kind, tier FROM ownership"):
        owner_by_addr[row["addr"]] = (
            owner_id(row["owner"] or "", row["kind"] or ""),
            row["tier"] or "")

    # Per-file coverage. A function counts as accounted for when its band is
    # auto, candidate or file: in every one of those the reference source
    # says something about it.
    files: dict[tuple[str, str], dict[str, Any]] = {}
    for row in _rows(conn,
                     "SELECT a.tree, a.rel, a.band, a.addr "
                     "FROM alignments a "
                     "WHERE a.file_id IS NOT NULL AND a.band <> 'residual'"):
        key = (row["tree"], row["rel"])
        entry = files.setdefault(key, {"tree": row["tree"], "rel": row["rel"],
                                       "aligned": 0, "auto": 0, "candidate": 0,
                                       "file": 0, "bytes": 0})
        band = row["band"]
        entry["aligned"] += 1
        if band == "auto":
            entry["auto"] += 1
        elif band == "candidate":
            entry["candidate"] += 1
        elif band == "file":
            entry["file"] += 1
        entry["bytes"] += size_map.get(row["addr"], 0)
    for row in _rows(conn,
                     "SELECT tree, rel, lines, methods FROM source_files"):
        key = (row["tree"], row["rel"])
        entry = files.setdefault(key, {"tree": row["tree"], "rel": row["rel"],
                                       "aligned": 0, "auto": 0, "candidate": 0,
                                       "file": 0, "bytes": 0})
        entry["source_lines"] = int(row["lines"] or 0)
        entry["source_symbols"] = int(row["methods"] or 0)
    file_rows = sorted(files.values(),
                       key=lambda item: (-item["aligned"], item["rel"]))

    # Per-module coverage: the top directory of each file.
    modules: dict[tuple[str, str], dict[str, Any]] = {}
    for entry in file_rows:
        module = entry["rel"].split("/")[0]
        key = (entry["tree"], module)
        bucket = modules.setdefault(key, {
            "tree": entry["tree"], "module": module, "aligned": 0,
            "auto": 0, "bytes": 0, "files": 0, "source_lines": 0,
        })
        bucket["aligned"] += entry["aligned"]
        bucket["auto"] += entry["auto"]
        bucket["bytes"] += entry["bytes"]
        bucket["files"] += 1
        bucket["source_lines"] += entry.get("source_lines") or 0
    module_rows = sorted(modules.values(), key=lambda item: -item["aligned"])

    # Per-class coverage. A binary-band row carries the class name the
    # *reference* binary knew, so it is counted separately: mixing the two
    # would claim the target's RTTI said something it did not.
    classes: dict[str, dict[str, Any]] = {}
    for row in _rows(conn,
                     "SELECT a.cls, a.band, a.addr FROM alignments a "
                     "WHERE a.cls IS NOT NULL AND a.cls <> ''"):
        cls = row["cls"]
        entry = classes.setdefault(cls, {"cls": cls, "aligned": 0, "auto": 0,
                                         "binary": 0, "bytes": 0})
        entry["aligned"] += 1
        if row["band"] == "auto":
            entry["auto"] += 1
        elif row["band"] == "binary":
            entry["binary"] += 1
        entry["bytes"] += size_map.get(row["addr"], 0)
    class_rows = sorted(classes.values(), key=lambda item: -item["aligned"])

    # Per-function detail. Every real code function is listed, whether or
    # not it was aligned: a function with no alignment row is residual.
    #
    # The rows are positional arrays, not objects. A named field costs
    # about twenty bytes in JSON, and with seventy thousand functions
    # that is megabytes of repeated text. A row is:
    #
    #   0 address   1 size     2 band      3 confidence
    #   4 path index            5 symbol   6 class
    #   7 line     8 evidence
    #
    # The band is an index into BAND_NAMES in the page, and the path is
    # an index into the path table below.
    #
    # We stream alignments in band order (fast with align_band index),
    # look up sizes from the map we already built, and load evidence
    # strings in a single sequential scan of funcs.
    paths: list[str] = []
    path_index: dict[str, int] = {}

    def path_id(rel: str) -> int:
        if not rel:
            return -1
        found = path_index.get(rel)
        if found is None:
            found = len(paths)
            path_index[rel] = found
            paths.append(rel)
        return found

    def _evidence(addr: str) -> list[str]:
        """Pull the evidence list for one function from the preloaded map."""
        row = _addr_evidence.get(addr)
        if row is None:
            return []
        strings = loads(row["strings"]) if row["strings"] else []
        refs = loads(row["file_refs"]) if row["file_refs"] else []
        names = loads(row["func_names"]) if row["func_names"] else []
        out: list[str] = []
        for text in strings[:4]:
            out.append(text[:70])
        for ref in refs[:3]:
            path = ref.get("path", "")
            line = ref.get("line")
            out.append(
                "%s:%s" % (path.split("\\")[-1], line)
                if line else path)
        for item in names[:2]:
            out.append(item)
        return out

    # Preload the evidence rows so we can look them up by addr in O(1).
    _addr_evidence: dict[str, Any] = {}
    for row in _rows(conn,
                     "SELECT addr, strings, file_refs, func_names "
                     "FROM funcs WHERE kind = 'code' ORDER BY addr"):
        _addr_evidence[row["addr"]] = row

    # Aligned rows, streamed in band order. The alignments table has an
    # index on band so each GROUP is fast.
    functions: list[list[Any]] = []
    for band_name in BAND_NAMES:
        for row in _rows(conn,
                         "SELECT addr, band, conf, tree, rel, symbol, cls, line "
                         "FROM alignments WHERE band = ? ORDER BY addr",
                         (band_name,)):
            # A binary-band row points at the reference binary, not at the
            # source tree, so its "path" is the reference's own address.
            if band_name == "binary":
                rel = "%s@%s" % (row["tree"] or "ref", row["rel"] or "")
            else:
                rel = row["rel"] or ""
            owner, tier = owner_by_addr.get(row["addr"], (0, ""))
            functions.append([
                row["addr"],
                size_map.get(row["addr"], 0),
                BAND_CODES[band_name],
                round(float(row["conf"] or 0.0), 3),
                path_id(rel),
                row["symbol"] or "",
                row["cls"] or "",
                int(row["line"] or 0),
                _evidence(row["addr"]),
                owner,
                tier,
            ])

    # Residual rows: code functions with no alignment row at all.
    # Collect all aligned addrs once, then stream funcs and skip those.
    aligned_addrs: set[str] = set()
    for row in _rows(conn, "SELECT addr FROM alignments"):
        aligned_addrs.add(row["addr"])
    for row in _rows(conn,
                     "SELECT addr, size, strings, file_refs, func_names "
                     "FROM funcs WHERE kind = 'code' ORDER BY size DESC"):
        if row["addr"] in aligned_addrs:
            continue
        strings = loads(row["strings"]) if row["strings"] else []
        refs = loads(row["file_refs"]) if row["file_refs"] else []
        names = loads(row["func_names"]) if row["func_names"] else []
        evidence: list[str] = []
        for text in strings[:4]:
            evidence.append(text[:70])
        for ref in refs[:3]:
            path = ref.get("path", "")
            line = ref.get("line")
            evidence.append(
                "%s:%s" % (path.split("\\")[-1], line)
                if line else path)
        for item in names[:2]:
            evidence.append(item)
        functions.append([
            row["addr"],
            int(row["size"] or 0),
            BAND_CODES["residual"],
            0.0,
            -1,
            "",
            "",
            0,
            evidence,
            owner_by_addr.get(row["addr"], (0, ""))[0],
            owner_by_addr.get(row["addr"], (0, ""))[1],
        ])

    # Reference source nothing was aligned to.
    used = {(row["tree"], row["rel"]) for row in _rows(
        conn, "SELECT DISTINCT tree, rel FROM alignments "
              "WHERE file_id IS NOT NULL AND band <> 'residual'")}
    unused = []
    for row in _rows(conn,
                     "SELECT tree, rel, lines, methods FROM source_files"):
        key = (row["tree"], row["rel"])
        if key in used:
            continue
        unused.append({"tree": row["tree"], "rel": row["rel"],
                       "lines": int(row["lines"] or 0),
                       "symbols": int(row["methods"] or 0)})
    unused.sort(key=lambda item: -item["lines"])

    pogo = meta.get("pogo", {}) or {}
    ltcg = ""
    if pogo.get("ltcg_text_bytes"):
        share = 100.0 * pogo["ltcg_text_bytes"] / max(1, meta.get("text_bytes", 1))
        ltcg = "%.1f%% of .text" % share
    pdb = ""
    for entry in meta.get("debug", []) or []:
        if entry.get("pdb"):
            pdb = entry["pdb"]

    source_files = _rows(conn, "SELECT COUNT(*) n FROM source_files")[0]["n"]
    source_symbols = _rows(conn, "SELECT COUNT(*) n FROM source_symbols")[0]["n"]
    source_literals = _rows(conn, "SELECT COUNT(*) n FROM source_literals")[0]["n"]

    meta_out = dict(meta)
    meta_out["ltcg"] = ltcg
    meta_out["pdb"] = pdb
    meta_out["source_files"] = int(source_files)
    meta_out["source_symbols"] = int(source_symbols)
    meta_out["source_literals"] = int(source_literals)

    return {
        "subtitle": subtitle,
        "summary": summary,
        "meta": meta_out,
        "paths": paths,
        "owners": owner_rows,
        "owner_names": owner_names,
        "files": file_rows,
        "modules": module_rows,
        "classes": class_rows,
        "functions": functions,
        "source_unused": unused,
    }


def write_report(conn: Any, name: str, destination: Path | None = None) -> Path:
    """Write the report and return its path.

    The payload is split into several script blocks so the browser only
    parses the part it needs: the function list is by far the biggest,
    and most visits never open it.
    """
    destination = Path(destination or out_dir(name))
    destination.mkdir(parents=True, exist_ok=True)
    data = build_data(conn, name)

    def block(value: Any) -> str:
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        # Keep the JSON from closing the script element.
        return text.replace("</", "<\\/")

    head = {key: value for key, value in data.items()
            if key not in ("files", "modules", "classes", "functions",
                           "source_unused")}
    page = (PAGE
            .replace("__TITLE__", html.escape(name))
            .replace("__DATA__", block(head))
            .replace("__FILES__", block(data["files"]))
            .replace("__MODULES__", block(data["modules"]))
            .replace("__CLASSES__", block(data["classes"]))
            .replace("__UNUSED__", block(data["source_unused"]))
            .replace("__FUNCTIONS__", block(data["functions"])))
    path = destination / "report.html"
    path.write_text(page, encoding="utf-8")
    return path
