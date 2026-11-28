# rcr - client reconstruction and matching portal

`rcr` recovers what can be recovered from a shipped client binary, aligns it
against reference source, and tracks the functions that still need work. It
includes:

- a lightweight, standard-library-only project portal;
- a separate FastAPI matching server for distributed workers;
- portable native matching clients for Windows, Linux, and macOS;
- host-specific packages for the exact Android NDK r10e GCC 4.8 compiler.

The portal and matching server are intentionally separate processes. The
portal is a small local UI and launcher; the matching server owns worker
registration, leases, project manifests, toolchain downloads, and
authoritative verification.

## Current project

The first published project is:

| Project ID | Target | Scope | Exact function universe |
|---|---|---|---:|
| `mcpe0132_ax86` | Minecraft: Pocket Edition 0.13.2, Android x86 | `libminecraftpe.so` main library | 19,369 |

The canonical function universes are:

```text
out/mcpe012_ax86/match/manifest.json
out/mcpe0132_ax86/match/manifest.json
```

`matching.db` is mutable matching state layered on each manifest. It is
reconciled so every manifest function has exactly one row and no stale row
survives outside the manifest. Both Android x86 projects are listed in the
portal. The `libfmod` and `libgnustl` 0.13.2 exports are available as
contribution trees, but they are not portal matching projects in this release.

Current checkout snapshot:

| Project | Total | Matched | Partial | Not started | Needs work | In progress | Skipped |
|---|---:|---:|---:|---:|---:|---:|---:|
| `mcpe0132_ax86` | 19,369 | 33 | 18 | 18,871 | 24 | 1 | 422 |
| `mcpe012_ax86` | 17,127 | 0 | 0 | 17,127 | 0 | 0 | 0 |

The live values are available from the portal or the command line:

```console
rcr project stats mcpe0132_ax86
rcr project stats mcpe012_ax86
```

## Quick start from source

Python 3.11 or newer is required.

```console
cd rcr
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   .venv/bin/activate
python -m pip install -e ".[server,providers]"
```

Configure one or more LLM provider profiles with `rcr config` (also available
as `rcr workflow config`), then start the matching server and portal in
separate terminals:

```console
rcr workflow config
rcr server --host 127.0.0.1 --port 8766
rcr web
```

Open <http://127.0.0.1:8080>. The public portal shows project progress,
searchable function status, native client downloads, and contribution
instructions. It is read-only: visiting the site never starts a worker process
on the machine hosting it.

For hands-on work on one function, open the built-in desktop window:

```console
rcr workflow manual mcpe0132_ax86 001fb8c0
# or: rcr manual mcpe0132_ax86 001fb8c0
```

Leave out the address and the editor opens the next function handed out by the
matching server:

```console
rcr manual mcpe0132_ax86
```

Inside the window, **Next** claims the next available function, **Random**
claims a random available one, and the **Address** textbox plus **Open** button
open a specific function (for example `0x001fb8c0` or `001fb8c0`). Switching
functions releases the current claim and skips addresses already tried in this
session. Work comes from the matching server when it is reachable; if it is not,
the editor falls back to the local matching database and says so in the status
line. Useful flags are `--server URL`, `--local` (skip the server entirely) and
`--no-verify-ssl` for a self-signed server certificate.

The window uses Tk from the Python standard library, so the same command works
on Windows, macOS and Linux with a desktop session (on some Linux distributions
Tk is a separate package, for example `python3-tk`). It shows only the target
function's body and the `roc-flags` note as editable; the metadata header,
includes, helper definitions, function name and signature stay locked. The
assembly, decompilation, names, locals, variables and verification notes are
read-only. The **Calls / GOT** tab decodes the target bytes and lists each call
target plus every GOT-relative reference. It labels generated PIC helpers and
PLT thunks as bodies you do not need to reconstruct, and it distinguishes a
GOT-relative `lea` (local/hidden object: declare it `static`/hidden) from a GOT
`mov` (external object: declare it `extern`). **Check** compiles the draft
without changing stored results, and reports the first real compiler
diagnostic (with file and line) instead of only a return code;
**Submit** saves the candidate and records the verified score on the matching
server (or locally when using the fallback). Verification always uses the
trusted compiler flags from the analysis database, not the editable note.

The local matching server defaults to plain HTTP on the loopback address
`http://127.0.0.1:8766`. For HTTPS, start it with `--tls`; it then creates a
self-signed certificate on first start unless `--cert` and `--key` point to
an existing certificate. The portal and matching client accept that local
certificate by default. For a remote deployment, use a certificate signed by
a trusted CA and enable certificate verification on the client.

## Public project portal

Start the portal with:

```console
rcr web [--host 127.0.0.1] [--port 8080]
```

The default bind address is `127.0.0.1`. The portal is a read-only public
website intended for visitors and contributors; it is not a local operator
dashboard. Pages include:

- `/` - project cards, aggregate verified progress, and a current work queue;
- `/projects/mcpe0132_ax86` - exact 0.13.2 project statistics;
- `/projects/mcpe012_ax86` - exact 0.12.1 project statistics;
- `/projects/<id>/functions` - searchable, status-filtered function index;
- `/downloads` - native client archives and SHA-256 values;
- `/contribute` - deployment-specific setup and contribution instructions.

The legacy `/setup` address redirects to `/contribute`. There are no
browser-triggered worker, job, or preflight endpoints. A visitor's browser
never starts a process on the portal host. Contributors run the native client
on their own computers:

```console
rcr-client.exe --server https://matching-server.example setup
rcr-client.exe --server https://matching-server.example work mcpe0132_ax86
```

```console
./rcr-client --server https://matching-server.example setup
./rcr-client --server https://matching-server.example work mcpe0132_ax86
```

The worker claims functions through the matching server, compiles candidates
locally with the exact host toolchain, and submits each candidate back to the
server. The server performs the authoritative compile, score, and progress
update; the client never marks a function matched from a local-only check.

The contribution guide presents two paths. The automated worker requires the
contributor to run setup, choose an AI provider, and select a model. Manual
contributors can instead use the source-checkout reconstruction GUI, where no
AI provider or model is required. The GUI provides pseudocode and assembly
beside an editable function body, plus local Check and Submit controls.

### Public deployment configuration

The `site` object in `rcr/web/projects.json` controls public identity and
contribution destinations:

```json
{
  "site": {
    "name": "RCR Reconstruction Project",
    "tagline": "Recovering shipped game code, one server-verified function at a time.",
    "description": "An open reconstruction effort with reproducible compiler matching.",
    "matching_server_url": "https://matching-server.example",
    "repository_url": "https://github.com/example/rcr",
    "issues_url": "https://github.com/example/rcr/issues",
    "community_url": "https://discord.example/rcr"
  }
}
```

Repository, issue tracker, and community destinations must use HTTPS. The
matching server may also use plain HTTP when its host is loopback; every
remote matching server must use HTTPS. If no public matching-server URL is
configured, the contribution guide clearly identifies the value as
deployment-provided instead of inventing a host-local address.

Read-only JSON endpoints are available at:

- `/api/site`;
- `/api/projects`;
- `/api/projects/<id>`;
- `/api/projects/<id>/functions?q=&status=&page=&per_page=`;
- `/api/projects/<id>/functions/<address>`.

The public function status buckets are `matched`, `partial`, `not_started`,
`needs_work`, `in_progress`, and `skipped`. The portal never displays API
keys. Provider secrets remain in the contributor's local configuration or in
environment variables and are only used by the native client.

The portal uses only the Python standard library. The matching server and
its FastAPI/Uvicorn stack are not imported by the portal process; project
progress is read directly from the manifest and SQLite database.

## Matching server

The matching server is a separate API. Its local default is plain HTTP on
`127.0.0.1:8766`:

```console
rcr server --host 127.0.0.1 --port 8766
```

Plain HTTP is accepted only for loopback hosts. A remote server must use
TLS:

```console
rcr server --host 0.0.0.0 --port 8443 --tls \
  --cert server.crt --key server.key
```

It provides:

- worker registration, bearer-token authentication, and heartbeats;
- project manifests and function source, assembly, and pseudocode;
- expiring function claims;
- authoritative source submission and verification;
- host-aware toolchain discovery, checksum-verified downloads, and archives;
- worker persistence in `server/workers.json`.

The server binds to `127.0.0.1` by default. Plain HTTP is refused for
non-loopback hosts; use `--tls` when exposing the server to a network.

### Launcher scripts

The repository includes separate foreground launchers for the server and the
server-backed matching worker. On Windows, run them in two terminals:

```console
.\start_server.bat
.\start_working.bat
```

On Linux or macOS:

```console
chmod +x start_server.sh start_working.sh
./start_server.sh
./start_working.sh
```

The working launcher forwards all arguments to `rcr work`, so a targeted or
debug run is available without changing the script:

```console
.\start_working.bat --debug --once
./start_working.sh mcpe0132_ax86 --debug --once
```

In an interactive terminal, `rcr work` first asks whether to change the AI
provider or model for that run. Native `rcr-client work` runs, including
`rcr://` launches from the website, use the same prompt before starting the
worker. Answer `y` to open the saved-provider menu: choose a saved
configuration, then a model. Press `a` on that menu to add another
configuration for the same built-in provider with a different API key;
`rcr config` uses the same menus. Added profiles get IDs such as `openai-2`, so
each worker can select a different saved API key with `--provider openai-2`.
Press Enter or answer `n` to use the default configuration. Explicit
`--provider`/`--model` arguments skip the prompt, as do non-interactive runs
and `RCR_WORK_NO_PROMPT=1`. A client without a chosen leaderboard username is
also asked to choose one once; that name is then saved on the machine.

Both launchers use `.venv` when it exists and otherwise use `python` on Windows
or `python3` on Unix. Set `RCR_PYTHON` to select another interpreter. If
`RCR_SERVER` is set, the working launcher passes it explicitly; otherwise it
uses the URL saved by `setup` and then the normal local default. The server
launcher also accepts `RCR_HOST`, `RCR_PORT`, `RCR_CERT`, and `RCR_KEY`.
Set `RCR_TLS=1` to start it with HTTPS instead of the local HTTP default.
Configure and register the worker with `rcr match-client setup` before its
first working run.

## Native matching client

Release archives contain the native matching program and a short README.
They do **not** contain an NDK toolchain or project data. The client pulls
both later from the matching server and verifies the toolchain archive's
SHA-256 before extraction.

### Windows

```console
rcr-client.exe --server https://matching-server:8443 setup
rcr-client.exe --server https://matching-server:8443 work mcpe0132_ax86
```

### Linux and macOS

```console
chmod +x rcr-client
./rcr-client --server https://matching-server:8443 setup
./rcr-client --server https://matching-server:8443 work mcpe0132_ax86
```

`setup` registers a worker and configures the provider locally. `work` pulls
the project manifest and exact host toolchain, claims a function, generates
and compiles candidates locally, submits them for authoritative verification,
and releases the lease. Local compilation is only a compiler gate; the
matching server's verified score and status are the only values used to mark
a function as matched or partial.

Each function prints its starting server score, every server-verified
candidate's score, status, and improvement, a final `initial% -> best%`
summary, and the running processed/matched/partial/failed totals. Compiler
and source-policy failures are also reported instead of being hidden behind a
generic "no compilable candidate" message. The matching database retains the
best verified score and canonical source: a later lower-scoring attempt
increases the attempt count but cannot regress progress or overwrite the
best reconstruction. Add `--debug` to print the full provider prompt and
response:

```console
rcr work --debug --once --max-attempts 3
```

Before ordinary work is claimed, the matching server classifies Android x86
PIC PLT thunks in one authoritative batch. These are linker-generated targets
that a standalone C++ translation unit cannot reproduce under the verifier's
no-inline-assembly policy, so they are recorded as skipped rather than being
sent through repeated zero-score model attempts. The same startup step skips
compiler-generated trivial return stubs (a bare `ret`, `xor eax, eax; ret`,
`mov eax, 0/1; ret`, and equivalent complete byte sequences). They can be
byte-exact, but they contain no developer-written logic to reconstruct, so
they are recorded as skipped instead of inflating the matched count. Ordinary
one-line methods that read arguments or memory are not classified as stubs.

An existing database can be classified without a worker:

```console
rcr match classify-stubs mcpe0132_ax86            # local matching database
rcr match-client classify-stubs mcpe0132_ax86     # authoritative server
```

The same commands are available from a source checkout:

```console
rcr match-client setup --server https://matching-server:8443
rcr match-client work mcpe0132_ax86 --server https://matching-server:8443
```

`rcr work mcpe0132_ax86` is a shortcut for the server-backed
`rcr match-client work` command. The project argument is optional:

```console
rcr work
rcr match-client work
```

To work on one function, pass its canonical eight-digit hexadecimal address.
The project is then resolved with the same normal precedence:

```console
rcr work 001fd4cb
rcr match-client work mcpe0132_ax86 --addr 001fd4cb
rcr-client work 001fd4cb
```

A non-hex positional value remains an explicit project name, so existing
project-based commands keep working. A targeted run claims only the requested
function and stops after that function instead of walking the queue.

When no project is supplied, the client uses `RCR_PROJECT`, then the project
selected by an earlier run, and finally the initial `mcpe0132_ax86` project.
An explicit project name always takes precedence. The older
`rcr workflow agent work` path is retained only as an explicit legacy local
workflow.

The default matching-server URL is `https://rcrserver.freblx.com:443`. A
locally started server still listens on `http://127.0.0.1:8766` unless you
override its host and port. After setup has saved a different server URL,
subsequent runs reuse it when no explicit `--server` option is given.

On the first interactive `work` run (or during `setup`), the client asks for a
public leaderboard username. Usernames are 3-32 characters and unique across
all clients, ignoring case; if yours is taken, choose another. The server
issues a token and the client saves it in `client_config.json`, so that PC
keeps the same identity on later runs. Clients upgraded from an older config
are asked once to replace any auto-derived display name; the saved worker ID
and token are preserved. Pass `--username NAME` for unattended runs. The
public `/leaderboard` page and the site's `/api/leaderboard` show
server-verified points (score improvements), exact matches, partial matches,
and submission counts. An exact match is credited once per function.

### Termux and thin clients

Termux clients are supported without installing the legacy Android NDK. Termux
is detected from its environment (`PREFIX`, `TERMUX_VERSION`, or the Termux
`/data/data/com.termux/files/usr` prefix), and the worker skips the local
compiler gate automatically. Candidates are sent directly to the matching
server; the server compiles them with its trusted NDK and is the only source
of verification scores.

Install the Python client in Termux with:

```console
pkg install python
python -m pip install -e ".[providers]"
rcr work mcpe0132_ax86 --server https://rcrserver.freblx.com:443
```

The `providers` extra contains no compiled dependencies: provider APIs are
called with the Python standard library. Termux therefore does not build
`jiter`, `maturin`, `pydantic-core`, or any other Rust-backed provider package.

The same behavior can be forced on any thin client, including one running on
an otherwise unsupported CPU, with `--server-side-only`:

```console
rcr work mcpe0132_ax86 --server-side-only
rcr-client work mcpe0132_ax86 --server-side-only
```

This mode needs a reachable matching server. It does not download or require a
local toolchain, and it accepts the same provider/model and username options
as an ordinary work run.

### TLS certificate verification

Certificate verification is off by default so the client can use the local
self-signed matching server. It is controlled consistently by the client,
toolchain puller, and matching client:

```console
rcr-client --server https://matching-server:8443 --verify-ssl setup
rcr-client --server https://matching-server:8443 --verify-ssl work mcpe0132_ax86
```

`--no-verify-ssl` explicitly disables verification. The equivalent
environment setting is `RCR_VERIFY_SSL=true`. A value selected during `setup`
is saved in `client_config.json`; an explicit command-line choice takes
precedence.

## Downloads

The portal serves native archives that are present in its download directory.
The supported release set is:

| Platform | Archive |
|---|---|
| Windows x86_64 | `rcr-client-windows-x64.zip` |
| Linux x86_64 | `rcr-client-linux-x64.zip` |
| macOS Intel x86_64 | `rcr-client-macos-x64.zip` |
| macOS Apple Silicon arm64 | `rcr-client-macos-arm64.zip` |

Here `x64` means `x86_64`. Every archive has a matching `.sha256` checksum
sidecar and `.json` release-metadata sidecar. The combined release metadata
is `client-release-catalog.json`, and the complete portal catalog is
`projects.json`.

Only the Windows native archive has been built in this checkout. Its current
SHA-256 is
`d0d4e9b9967973b02d5777e09a2710f707e8e375d0273a5f7b49fbbb3b3fd174`.
The other three are produced by the CI matrix. A portal displays “Not built
yet” for a catalog entry whose archive is absent from its download directory.

The Linux client is built on Ubuntu 24.04 and therefore has a glibc 2.39
baseline. It requires Ubuntu 24.04 or another Linux distribution with a
compatible or newer glibc.

### One-line POSIX installer

The website is served at `https://rcr.freblx.com`, and its downloads page
publishes a copyable installer at `/install.sh`. On Debian/Ubuntu, Termux, or
macOS with Homebrew:

```console
curl -fsSL https://rcr.freblx.com/install.sh | sh
```

or:

```console
wget -qO- https://rcr.freblx.com/install.sh | sh
```

The installer installs the apt, pkg, or Homebrew packages needed to build the
Python dependencies, downloads the verified `rcr-source.tar.gz` bundle, checks
its SHA-256 sidecar, creates an isolated virtual environment, installs RCR with
provider support, writes `rcr` and `rcr-client` launchers into `~/.local/bin`,
and adds that directory to the shell PATH. Provider support uses the standard
library HTTP client, so Termux does not build Rust-based SDK wheels. Download
URLs include the published checksum as a cache version, so a proxy cannot keep
serving an older archive under the same filename. The installer does not start
a worker. Run `rcr-client setup`, then `rcr work`.

The public URLs come from `download_base_url` and `matching_server_url` in
`rcr/web/projects.json`. `download_base_url` is the website host
(`https://rcr.freblx.com`), while `matching_server_url` remains the matching
server (`https://rcrserver.freblx.com:443`). The installer also accepts
`RCR_SOURCE_URL`, `RCR_INSTALL_DIR`, and `RCR_BIN_DIR` overrides.

Rebuild the hosted source bundle with:

```console
python scripts/build_source_installer.py --output-dir dist/downloads
```

The deploy script copies the bundle, its `.sha256` sidecar, and its `.json`
metadata when they are present in the release directory.

## Exact matching and supported platforms

Byte-exact matching for `mcpe012_ax86` and `mcpe0132_ax86` requires the legacy
Android NDK r10e x86 GCC 4.8 compiler. A modern host compiler is not a
substitute.

The matching server uses the trusted compiler matrix in
`server/toolchains/registry.json`. NDK r10e GCC 4.8 is the mandatory
baseline and uses the release flags recovered from its `x86-4.8/setup.mk`,
including `-fstrict-aliasing` and `-finline-limit=300`. An NDK r14b GCC
4.9 candidate may be considered only for an explicitly registered
client/address scope and never replaces the r10e baseline. Each attempt
records the candidate, profile, score, reason, and compiler output; the
highest score wins, with the mandatory baseline preferred on ties. The
downloadable client still uses r10e as its local compiler gate, while the
server remains the only authority that can mark a function matched.

| Host | Native client | Exact NDK compiler | Support |
|---|---|---|---|
| Windows x86_64 | x86_64 | Windows r10e package | Native |
| Linux x86_64 | x86_64 | Linux r10e package | Native |
| macOS Intel | x86_64 | macOS r10e package | Native |
| macOS Apple Silicon | arm64 | Intel macOS r10e package | Rosetta 2 required |
| Linux ARM64 | arm64 | No published r10e package | Unsupported for exact matching |
| Windows ARM64 | arm64 | No published r10e package | Unsupported for exact matching |

On Apple Silicon, install Rosetta 2 before running the worker:

```console
softwareupdate --install-rosetta
```

The client itself remains a native arm64 executable. Rosetta 2 is used only
for the legacy Intel macOS NDK compiler. Linux ARM64 and Windows ARM64 need
an x86_64 host, VM, or container for exact legacy-NDK matching.

## Exact progress accounting

The portal reports six mutually exclusive buckets. They always reconcile to
the canonical manifest total:

| Bucket | Meaning |
|---|---|
| Matched | Authoritatively verified at 100% |
| Partial | Verified below 100% but at least 50% |
| Not started | Unmatched and never attempted |
| Needs work | Unmatched with one or more prior attempts |
| In progress | Covered by a current claim/lease |
| Skipped | Explicitly excluded from matching |

The manifest is authoritative for the total. Reconciliation is available as:

```console
rcr project reconcile mcpe0132_ax86
rcr project reconcile mcpe012_ax86
```

By default, reconciliation creates a timestamped backup beside
`matching.db` before atomically replacing it. Use `--no-backup` only when a
backup is not wanted.

## Environment variables

| Variable | Purpose |
|---|---|
| `RCR_WORKSPACE` | Root for `work/`, `out/`, and project data. A source checkout uses the repository root by default. |
| `RCR_HOME` | Per-user RCR state directory; defaults to `~/.rcr`. |
| `RCR_CONFIG_DIR` | Override for `client_config.json` and `workflow_config.json`. |
| `RCR_TOOLCHAINS` | Downloaded toolchain cache; defaults to `$RCR_HOME/toolchains`. |
| `RCR_TOOLCHAIN_CACHE` | Fallback alias for `RCR_TOOLCHAINS`; used only when `RCR_TOOLCHAINS` is unset. |
| `RCR_PROJECTS` | Downloaded project-manifest cache. |
| `RCR_SCRATCH` | Compiler scratch directory. |
| `RCR_LOGS` | RCR log directory. |
| `RCR_SERVER` | Matching-server URL for the matching client and toolchain pull commands. Defaults to `https://rcrserver.freblx.com:443`; an explicit `--server` takes precedence. |
| `RCR_PROJECT` | Default project for `work` when no project argument is given. An explicit project name takes precedence. |
| `RCR_VERIFY_SSL` | Set to `true` to verify TLS certificates; the default accepts the local self-signed server certificate. |

The toolchain puller and worker now use the same cache root, so a download
made by one component is immediately visible to the other.

`rcr config` stores provider configurations as profiles. The saved-provider
menu lists each profile with its provider type, current model, and masked key.
Press `a` to choose a built-in provider and enter another API key; the new
profile is added alongside the existing one (`openai`, `openai-2`, ...).
An API key is required for every hosted provider. Adding the same provider
again with the same base URL and the same key is ignored and reuses the
existing profile, while a different key or endpoint creates a new profile.
Selecting a profile makes it the default and opens the model menu, where a
custom model ID can be typed with `c`. Use `rcr config --show` to inspect the
profiles and `rcr config --provider openai-2 --model <id>` to change one from a
script. Both `rcr config` and the `rcr work` launch prompt use the same menus.

Provider configuration may refer to environment variables rather than
storing a secret. The built-in providers and key variables are `openai`
(`OPENAI_API_KEY`), `anthropic` (`ANTHROPIC_API_KEY`), `openrouter`
(`OPENROUTER_API_KEY`), `together` (`TOGETHER_API_KEY`), `groq`
(`GROQ_API_KEY`), `nvidia-nim` (`NVIDIA_NIM_API_KEY`), `deepseek`
(`DEEPSEEK_API_KEY`), `mistral` (`MISTRAL_API_KEY`), `xai` (`XAI_API_KEY`),
`perplexity` (`PERPLEXITY_API_KEY`), `cerebras` (`CEREBRAS_API_KEY`), `gemini`
(`GEMINI_API_KEY`), and `amd` (`RADEON_API_KEY`). Each of these has a
documented model-list API that accepts the provider key; Anthropic uses
`x-api-key` and `/v1/models`, while the others use Bearer auth at their
provider-specific `/models` path. AMD uses the Radeon Cloud Token Factory
base URL (`https://developer.amd.com.cn/radeon/api/v1`) and its model list may
include aliases, which are selectable as model IDs. Ollama needs no API key;
its URL is configured in the workflow configuration and its model list comes
from `/api/tags`. The portal exposes only a boolean indicating whether a key
is available.

The legacy `rcr agent` path also accepts `RCR_MODEL`, `RCR_MODEL_KIND`,
`RCR_BASE_URL`, and `RCR_API_KEY`.

## Building native clients

PyInstaller cannot cross-compile native executables, so each platform must be
built on a matching runner.

```console
python -m pip install -e ".[build,providers]"
python scripts/build_client.py
```

Outputs are written to `dist/downloads/`:

```text
rcr-client-<os>-<arch>.zip
rcr-client-<os>-<arch>.sha256
rcr-client-<os>-<arch>.json
```

The JSON and `.sha256` files are release metadata. A local build updates the
matching row in its checkout's `rcr/web/projects.json`.

`.github/workflows/build-client.yml` builds the four native targets:

- `windows-latest` -> Windows x86_64;
- `ubuntu-24.04` -> Linux x86_64;
- `macos-15-intel` -> macOS x86_64;
- `macos-15` -> macOS arm64.

Each CI job verifies the runner architecture, the archive, and the SHA-256
sidecar. The collector requires the exact four-file platform set, checks
every digest and size, validates the metadata platform labels, and inspects
the PE, ELF, or Mach-O executable architecture.

CI publishes these artifacts:

- `client-<platform>` - one archive and its two sidecars;
- `client-release-catalog` - the combined catalog and updated
  `projects.json`;
- `portal-release` - a complete, verified directory that can be installed
  into a portal's download directory, including the one-line installer's
  verified source bundle.

A `client-*` tag also publishes all four archives, their sidecars,
`client-release-catalog.json`, and `projects.json` as GitHub release assets.

To collect already-downloaded CI artifacts locally:

```console
python scripts/collect_client_releases.py \
  --directory dist/downloads \
  --catalog rcr/web/projects.json
```

The collector requires all four platforms by default. `--allow-partial` is
available only for local development with a single completed build.

### Deploying the portal catalog and downloads

The intended deployment unit is the verified `portal-release` directory.
Install it with:

```console
python scripts/deploy_portal_release.py \
  --source path/to/portal-release \
  --destination dist/downloads \
  --catalog rcr/web/projects.json
```

The deployment script verifies all four archives again, updates the portal
catalog atomically, and copies only the files the portal needs. Start the
portal with:

```console
rcr web --download-dir dist/downloads
```

For a portal whose files live elsewhere, use both options:

```console
rcr web \
  --config /srv/rcr-portal/projects.json \
  --download-dir /srv/rcr-portal
```

## Building the exact NDK packages

The server registry is `server/toolchains/registry.json`. One logical
package, `android-ndk-r10e-x86-4.8`, has Windows, Linux, and macOS host
variants.

Build a variant with:

```console
python scripts/build_toolchain_package.py --platform windows-x86_64
python scripts/build_toolchain_package.py --platform linux-x86_64
python scripts/build_toolchain_package.py --platform darwin-x86_64
```

The script downloads the corresponding official Google NDK r10e archive,
verifies its published SHA-1, trims it to GCC 4.8, the Android 9 x86
sysroot, and gnustl, preserves executable modes, and records the resulting
SHA-256 in the server registry. If the official archive is already available,
pass it with `--source-archive /path/to/archive.zip`; the same SHA-1 check is
still applied. The large official source archive is deleted after packaging
unless `--keep-source` is supplied.

Published package checksums:

| Package | Variant | SHA-256 |
|---|---|---|
| `android-ndk-r10e-x86-4.8` | `windows-x86_64` | `2bbbee20bfa0bef679284564e4a8c62b1a2fc2711fae797feaa3cffa3be129a3` |
| `android-ndk-r10e-x86-4.8` | `linux-x86_64` | `18e1354e6f23036205e0e66623b12a93de0d0f1d76001ee03da192a725031ac8` |
| `android-ndk-r10e-x86-4.8` | `darwin-x86_64` | `ffa795aef9944e1fbe6bba5f1407dd1c992120af43b2f7114c8ece6e2feb8fff` |
| `android-ndk-r14b-x86-4.9` | `windows-x86_64` | `a9fa715f9741693ecf956f6cb43f4b3cd3fa9f69900aac182256a64a68e59b56` |

The r14b archive is a scoped server-side verification candidate, not a
replacement for the r10e baseline and not a client download. The registry
also records a SHA-256 digest for each installed compiler executable; the
server refuses a cache record whose executable bytes do not match that
trusted digest, even if its JSON metadata claims a successful smoke test.

The Windows package keeps its historical gnustl layout at
`sources/cxx-stl/gnu-libstdc++/4.8/libs/libgnustl_shared.so`. The Linux and
macOS packages contain and reference only the exact x86 runtime at
`sources/cxx-stl/gnu-libstdc++/4.8/libs/x86/libgnustl_shared.so`.

Toolchain metadata contains only package-relative paths. The resolver
rejects absolute paths and traversal before a downloaded package can be
used.

## Data layout

```text
rcr/
  rcr/
    client/       native matching client and remote worker
    server/       FastAPI matching server
    web/          standard-library portal, catalog, preflight, launcher
    verify/       compiler, scoring, and toolchain resolver
    workflow/     local agent workflow and provider configuration
  out/
    mcpe0132_ax86/match/
      manifest.json
      matching.db
  work/
    mcpe0132_ax86/rcr.db
  server/
    toolchains/
      registry.json
      android-ndk-r10e-x86-4.8*.zip
  dist/downloads/ native client release archives
```

The reference source trees used by the legacy analysis pipeline remain
read-only.

## Legacy analysis and alignment

The original analysis pipeline still recovers compiler metadata, assertion
anchors, RTTI, function boundaries, call graphs, and source-alignment
evidence from PE, ELF, and Mach-O binaries. Alignment combines independent
signals such as assert anchors, function names, literals, RTTI classes,
virtual slots, call graphs, and size.

The result is placed in one of three bands:

- **auto** (>= 0.80): reuse the source verbatim;
- **candidate** (0.45-0.80): evidence points to source but needs confirmation;
- **residual** (< 0.45): no reference source accounts for the function.

This legacy path complements the Android NDK matching workflow; it is not a
replacement for the exact GCC 4.8 compiler required by the current project.

## Development checks

```console
python -m unittest discover -s tests -v
python -m compileall -q rcr scripts tests
```

The tests cover normalized host detection, Rosetta selection, safe relative
toolchain paths, exact progress accounting, manifest reconciliation, the
remote worker's claim/submit/release lifecycle, TLS configuration, unified
cache roots, strict release-platform validation, and Darwin download
recommendations.
