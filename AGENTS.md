# AGENTS.md

Guidance for AI coding agents working in the Roblox Client Reconstruction
(RCR) repository. This file is the operational contract for agents such as
OpenCode, Codex, and Claude Code. Read the repository `README.md` for deeper
architecture and release details.

## 1. Start every project task by fetching the available projects

Before running any project-specific analysis, claim, pull, worker, edit, or
submit command:

1. Fetch the live, read-only project catalog from `GET /api/projects`.

   In an extracted native package, use either of these commands:

   ```console
   curl -fsSL https://rcr.freblx.com/api/projects
   ```

   ```powershell
   (Invoke-RestMethod https://rcr.freblx.com/api/projects) | ConvertTo-Json -Depth 6
   ```

   In a source checkout, the helper prints the same catalog in a compact
   table and accepts `RCR_PORTAL_URL` or `--portal` for a local portal:

   ```console
   python scripts/fetch_projects.py
   python scripts/fetch_projects.py --portal http://127.0.0.1:8080
   ```

2. Show the user the available project IDs and titles.

3. Ask: **“Which project should I work on?”**

4. Wait for the user's answer. Do not run a project-specific command until a
   project has been selected.

If the current request already names a project explicitly, fetch the catalog
to validate that the project ID is available, then proceed with that exact
ID; do not ask the same question again. If the request is ambiguous, ask and
wait. Never silently use the client's fallback project.

The native client can default to `mcpe0132_ax86`, but an agent must not rely
on that default. The whole project is the default target only after the user
has selected the project. A function address narrows work to one function; it
does not select the project by itself.

## 2. Non-negotiable rules

- **The portal is read-only.** It may publish catalogs, progress, downloads,
  and `rcr://` links. It must never start a worker or another process on the
  portal host. Native work runs on the contributor's own computer.
- **Use exact, user-supplied or server-listed function addresses.** A valid
  address is exactly eight hexadecimal digits, such as `001ff100`. Never
  generate, randomize, guess, increment, or silently replace an address.
- **Never fabricate verification results or scores.** The matching server's
  compile, score, status, flags, and reason are authoritative. Do not mark a
  function matched based only on a local compile or visual resemblance.
- **Do not expose secrets.** Worker tokens, provider API keys, certificates,
  and saved configuration remain local. Do not print, commit, paste, or put
  them in logs, issue reports, or chat.
- **Use the exact r10e GCC 4.8 toolchain** for normal Android x86 project
  verification. `android-ndk-r14b-x86-4.9` is a scoped server-side candidate
  only; it is not a client replacement and must not be substituted locally.
- **Preserve unrelated work.** Inspect `git status` before editing or staging.
  Never rewrite live databases, generated analysis state, or another
  contributor's changes merely to make a test or build pass.
- **Do not push unless explicitly asked.** Make local commits only when the
  task requires a commit. Never publish a remote branch, tag, or release
  without an explicit request.

The contribution-page wording that expresses the operating boundary is:

> Run the worker on your machine. The website is read-only. Your browser never starts a process on the portal host. Download a native client for the AI-assisted worker, or use the source-checkout manual decompilation GUI on your own computer.

## 3. Repository map

```text
rcr/
  rcr/client/       native matching client and remote worker
  rcr/server/       FastAPI matching server and authoritative scoring
  rcr/web/          read-only public portal, catalog, and launcher
  rcr/verify/       compiler, scoring, and toolchain resolver
  rcr/workflow/     local matching workflow and provider configuration
  scripts/          build, release, portal, and project-fetch helpers
  server/           trusted toolchain registry and packages
  tests/            unit and integration regressions
  out/<project>/    human-facing function files and matching state
  work/<project>/   analysis database and prepared project data
```

Important files:

- `rcr/client/main.py`: native-client commands and protocol handling.
- `rcr/client/worker.py`: automated claim/process/submit/release lifecycle.
- `rcr/server/main.py`: server-backed ownership and verification rules.
- `rcr/web/app.py`: public, read-only portal routes.
- `rcr/web/projects.json`: allowlisted project and download catalog.
- `scripts/client_README.txt`: guide bundled as `README.txt` in every native
  package.
- `scripts/fetch_projects.py`: read-only available-project fetcher used by
  agents.
- `out/<project>/match/matching.db`: live matching state. Do not hand-edit,
  reset, stage, or replace it as part of an unrelated change.

## 4. Native-client command reference

A downloaded archive contains `rcr-client.exe` on Windows or `rcr-client` on
Linux/macOS plus a complete `README.txt`. From a source checkout, the
equivalent server-backed wrapper is:

```console
python -m rcr.cli match-client <command> ...
```

Global connection options go before the command:

```console
rcr-client --server https://matching-server:8443 --verify-ssl <command> ...
```

Remote matching servers require HTTPS. Plain HTTP is allowed only for a
loopback server such as `http://127.0.0.1:8766`.

### Setup and identity

```console
rcr-client setup
rcr-client --server https://matching-server:8443 --verify-ssl setup
rcr-client register <worker-id> <name> [--capabilities comma,list]
rcr-client login <worker-id> <token> [--name <name>]
```

`setup` saves the worker identity, server origin, and provider configuration
on the local machine. Keep the saved worker token private.

### Inspect projects and functions

```console
rcr-client list <project> [--status unmatched|partial|matched|claimed|skipped]
rcr-client get <project> <address> [--limit 8000]
rcr-client next <project> [--status unmatched] [--hours 2]
```

- `list` shows functions and their status, owner, band, score, and name.
- `get` prints metadata, pseudocode, assembly, and current source.
- `next` claims the next available matching function.

The public portal exposes equivalent read-only views:

```text
GET /api/projects
GET /api/projects/<project>/functions?status=needs_work
GET /api/projects/<project>/functions/<address>
```

### Claim a specific function

Yes—there is a dedicated server-backed command:

```console
rcr-client claim <project> <address> [--hours 2]
```

Example:

```console
rcr-client claim mcpe0132_ax86 001ff100 --hours 2
```

From a source checkout:

```console
python -m rcr.cli match-client claim mcpe0132_ax86 001ff100 --hours 2
```

The claim has a lease (two hours by default). The same worker must keep the
claim active when it submits the function. If another worker already owns
the function, the server rejects the claim; do not try to steal or release
another worker's lease. Use `next` instead when any available function is
acceptable.

Release your own lease when it is no longer needed:

```console
rcr-client release <project> <address> [--reason "reason"]
```

An exact server-side match is released automatically.

### Run the automated worker

```console
rcr-client work <project>
rcr-client work <project> --addr <address>
```

Useful options:

```text
--provider NAME       Override the configured provider
--model NAME          Override the configured model
--max-attempts N      Attempts per function (default: 3)
--max-functions N     Stop after N functions; 0 means continue
--once                Process one function and stop
--quiet               Reduce output
--debug               Show the complete provider prompt and response
```

Without `--addr`, the worker handles the selected project's remaining work.
With `--addr`, it handles only that exact function. The worker claims and
releases functions itself; do not run a manual submission for the same
function concurrently.

### Pull, edit, check, submit, and release

The supported manual sequence is:

1. Pull project function files:

   ```console
   rcr-client pull <project>
   ```

   This creates `out/<project>/match/{pseudo,asm,src}/` when needed. It
   downloads pseudocode, assembly, and source files only; it does not install
   the toolchain or create the local analysis/matching databases.

2. Claim the selected function:

   ```console
   rcr-client claim <project> <address> --hours 2
   ```

3. Edit the candidate source, normally at:

   ```text
   out/<project>/match/src/<address>.cpp
   ```

4. Optionally run a local check in a prepared source checkout:

   ```console
   rcr-client verify <project> <address> [--file <source-file>]
   ```

   Local verification requires `work/<project>/rcr.db` with target bytes,
   `out/<project>/match/matching.db`, and the exact compiler toolchain. The
   standalone archive does not contain those prerequisites, `pull` does not
   download them, and the automated worker does not create the local analysis
   or matching databases or target files. A standalone package should use
   `submit` for the authoritative server-side compile and score.

5. Submit the candidate:

   ```console
   rcr-client submit <project> <address> [--file <source-file>] [--notes "notes"]
   ```

   The worker must currently own the claim. Without `--file`, the client
   resolves the candidate from the local `src` directory and falls back to
   standard input if no file is found. Do not pass an invented `--score`.

6. Release the function if it is still claimed:

   ```console
   rcr-client release <project> <address>
   ```

7. Inspect the server result:

   ```console
   rcr-client list <project> --status matched
   ```

Related commands:

```console
rcr-client push <project> [--all]
rcr-client export <project> <server-side-pseudo-jsonl-path>
```

`push` synchronizes local source (or, with `--all`, pseudo/assembly) files;
it is not the authoritative submission. `export` operates on a server-side
path and may require server privileges.

## 5. Agent-assisted manual reconstruction

When using OpenCode, Codex, Claude Code, or another coding agent alongside
the worker or manual GUI:

1. Fetch and select the project as described in section 1.
2. Fetch or view the exact function's pseudocode, assembly, and current source.
3. Make the smallest evidence-based source change.
4. Use the local check only when its prerequisites are present.
5. Submit while the worker owns the claim.
6. Read the server's score, reason, flags, and assembly feedback; iterate
   only when the server reports useful new evidence.
7. Release the claim when finished.

Do not replace a real function address with a generated placeholder, and do
not use a guessed address merely to make a command run.

## 6. Source-checkout development

Install the source client in an isolated environment:

```console
python -m pip install -e ".[server]"
```

Run the full checks before proposing a change:

```console
python -m unittest discover -s tests -v
python -m compileall -q rcr scripts tests
```

For a local, loopback-only matching server and portal:

```console
python -m rcr.cli server --host 127.0.0.1 --port 8766
python -m rcr.cli web --host 127.0.0.1 --port 8080
```

Useful environment variables:

| Variable | Purpose |
|---|---|
| `RCR_SERVER` | Matching-server URL; explicit `--server` takes precedence. |
| `RCR_PORTAL_URL` | Portal used by `scripts/fetch_projects.py`. |
| `RCR_PROJECT` | Default project for native `work`; explicit project wins. |
| `RCR_WORKSPACE` | Root for `work/` and `out/`; source checkout uses its root. |
| `RCR_HOME` | Per-user state, normally `~/.rcr`. |
| `RCR_CONFIG_DIR` | Override for saved client/workflow configuration. |
| `RCR_TOOLCHAINS` | Downloaded toolchain cache. |
| `RCR_PROJECTS` | Downloaded project-manifest cache. |
| `RCR_VERIFY_SSL` | Verify remote HTTPS certificates when true. |

Never edit `matching.db` or `rcr.db` as a substitute for the supported
commands. Back up a database before an explicitly requested repair operation,
and never stage live database changes with unrelated source edits.

## 7. Toolchains and verification

The Android x86 baseline is `android-ndk-r10e-x86-4.8` with GCC 4.8.
Inspect or fetch it with:

```console
rcr pull toolchain list
rcr pull toolchain pull --package android-ndk-r10e-x86-4.8
rcr pull toolchain local
```

The exact package name and available host package should be confirmed from
the command output and `server/toolchains/registry.json`. Verify the archive
digest before use. Never silently switch to r14b/GCC 4.9, and never claim
that a local compiler result is the server's authoritative score.

## 8. Portal and protocol rules

- The contribution route must load the contribution page first. A trusted
  submit gesture may then launch `rcr://work?...` on the user's machine.
- A browser must never cause the portal host to start a worker.
- Protocol registration is per user on Windows, Linux, and macOS. Report
  registration failures instead of claiming success.
- Preserve the configured matching-server origin. Tokens are isolated by
  origin and must not be sent to another origin.
- Remote servers require HTTPS/TLS. Reject unknown explicit project IDs.
- The portal's public APIs are read-only. Mutating matching operations belong
  to the native client and matching server, never the public portal.

## 9. Releases and package integrity

Build the native client on its native operating system:

```console
python scripts/build_client.py
```

Every native archive must contain exactly the executable, `README.txt`, and
`AGENTS.md`. The README is loaded from `scripts/client_README.txt`, and the
agent guide is loaded from the repository-root `AGENTS.md`; update those
shared files rather than editing an archive by hand. Release outputs and
their metadata are:

```text
rcr-client-<os>-<arch>.zip
rcr-client-<os>-<arch>.sha256
rcr-client-<os>-<arch>.json
```

After changing a client or its README:

1. Build from a clean detached worktree.
2. Verify archive contents and that the bundled README matches the committed
   template.
3. Recompute the SHA-256 and size.
4. Update the matching catalog row and sidecars.
5. Verify the portal serves the exact expected bytes.
6. Stage only the intended source, test, and catalog changes.

PyInstaller cannot cross-compile native executables. Linux and macOS package
validation requires their native CI runners.

## 10. Git and change discipline

Before editing:

```console
git status --short
git diff -- <paths-you-plan-to-change>
```

Before committing:

```console
git diff --check
git diff --cached --stat
git diff --cached
```

Keep unrelated modifications unstaged. In particular, do not stage live
matching databases, generated outputs, provider secrets, or concurrent work
in `rcr/workflow/agent.py`, the manual GUI/classification code, portal
leaderboard/installer work, or other files outside the requested change.
Use selective staging when the working tree contains concurrent edits.

A complete agent change should have:

- a focused diff with no generated or secret files;
- regression tests for behavior changes;
- a clean full-suite run when practical;
- release checksums rebuilt from clean source when a packaged artifact
  changes;
- no remote push unless the user explicitly requested one.

## 11. Completion checklist

Before reporting completion, verify:

- [ ] The available projects were fetched from the portal.
- [ ] The user selected the project, or had already selected it explicitly.
- [ ] Every address came from the user or an authoritative server listing.
- [ ] The correct worker owns any claim used for submission.
- [ ] Local results were not presented as authoritative server scores.
- [ ] The claim was released when it was no longer needed.
- [ ] Secrets and live database changes were not exposed or staged.
- [ ] Tests and package integrity checks passed for the affected behavior.
- [ ] The final response names the commands and files involved and states
      clearly whether anything remains blocked.
