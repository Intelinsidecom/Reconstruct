RCR MATCHING CLIENT - COMMAND GUIDE
===================================

This archive contains the standalone RCR matching client, this command
reference, and AGENTS.md for AI coding agents. The client runs on your
computer. The contribution website is read-only and never starts a process
on the portal host.

The examples below use:

    ./rcr-client

On Windows, the executable name is "rcr-client.exe". Run commands from the
directory where you want project files and local results to be stored.


QUICK START
-----------

1. Extract the archive.

2. Register with the matching server and configure an AI provider locally:

       ./rcr-client --server https://matching-server:8443 setup

   Setup saves your worker identity, server URL, and provider settings on your
   computer. After setup, the saved server URL is used automatically.

3. Work on the whole project:

       ./rcr-client work mcpe0132_ax86

4. Or narrow the worker to one function:

       ./rcr-client work mcpe0132_ax86 --addr 001ff100

The work command first pulls the project manifest and exact host toolchain.
After it claims a function, it pulls that function's pseudocode, assembly,
and source files and processes it. Every submitted candidate is compiled and
scored again by the matching server.


CONNECTION OPTIONS
------------------

These options may be placed before the command:

    --server URL
        Matching-server URL. If omitted, the client uses RCR_SERVER, the URL
        saved by setup, and then its built-in default.

    --verify-ssl
        Verify the matching server's HTTPS certificate. Use this for a remote
        server with a trusted CA.

    --no-verify-ssl
        Disable certificate verification. Use this only with a local
        self-signed test server, never for a remote server.

Remote matching servers must use HTTPS. Plain HTTP is allowed only for a
loopback server such as http://127.0.0.1:8766.


COMMAND REFERENCE
-----------------

setup
    Configure worker authentication, the matching server, and an AI provider.

        ./rcr-client setup

register-protocol
    Register the rcr:// contribution-page handler for the current user. The
    frozen client registers this automatically during setup.

        ./rcr-client register-protocol

work
    Run the automated matching worker.

        ./rcr-client work [project]
        ./rcr-client work [project] --addr ADDRESS
        ./rcr-client work ADDRESS

    An eight-digit address may be positional; it uses the saved or default
    project. Options:
        --addr ADDRESS       Work only on this eight-digit function address.
        --provider NAME      Override the configured AI provider.
        --model NAME         Override the configured model.
        --max-attempts N     Attempts per function (default: 3).
        --max-functions N    Stop after N functions; 0 means continue.
        --once               Work on one function and stop.
        --quiet              Reduce worker output.
        --debug              Show the complete provider prompt and response.

register
    Register a worker manually. The command prints a worker token; store it
    securely because it grants access to the worker's account.

        ./rcr-client register WORKER_ID NAME [--capabilities comma,list]

login
    Save an existing worker ID and token as the active local identity.

        ./rcr-client login WORKER_ID TOKEN [--name NAME]

client
    Select the target project and print its current progress.

        ./rcr-client client PROJECT

list
    List functions and their status, owner, band, score, and name.

        ./rcr-client list PROJECT
            [--status unmatched|partial|matched|claimed|skipped]
            [--owner OWNER]
            [--band BAND]
            [--limit N]

get
    Print one function's metadata, pseudocode, assembly, and current source.

        ./rcr-client get PROJECT ADDRESS [--limit N]

    --limit is the maximum number of characters printed per file.

next
    Claim the next available function matching the filters.

        ./rcr-client next PROJECT
            [--status STATUS]
            [--owner OWNER]
            [--band BAND]
            [--hours N]
            [--limit N]

claim
    Claim one specific function for a limited lease. The same worker must
    hold an active claim when it submits that function.

        ./rcr-client claim PROJECT ADDRESS [--hours N]

release
    Release a claimed function so another worker can take it.

        ./rcr-client release PROJECT ADDRESS [--reason TEXT]

pull
    Pull all available project function files from the matching server.

        ./rcr-client pull PROJECT

    Missing destination folders are created automatically. This downloads
    pseudocode, assembly, and source files only. It does not install the
    compiler toolchain or create the project's analysis or matching
    databases. Files are saved under:

        out/PROJECT/match/pseudo/
        out/PROJECT/match/asm/
        out/PROJECT/match/src/

push
    Push local source-file changes to the server. Add --all to include
    pseudocode and assembly. This synchronizes files; it does not submit a
    function for final server scoring.

        ./rcr-client push PROJECT [--all]

verify
    Check a candidate locally. The manual GUI calls this action "Check".

        ./rcr-client verify PROJECT ADDRESS [--file SOURCE_FILE]

    Without --file, the client checks out/PROJECT/match/src/ADDRESS.cpp.

    This local check is intended for a prepared source checkout or manual-GUI
    environment. It requires all of the following:

        work/PROJECT/rcr.db
            The project analysis database, including the target bytes.
        out/PROJECT/match/matching.db
            The project matching database.
        The exact compiler toolchain for the project.

    The standalone archive does not include these prerequisites, pull does
    not download them, and the automated worker does not create the local
    analysis or matching databases or target files. Without them, this
    command cannot produce a meaningful local score. Use submit while the
    function is claimed when you need the matching server's authoritative
    compile and score.

submit
    Submit one source candidate to the matching server for verification.

        ./rcr-client submit PROJECT ADDRESS
            [--file SOURCE_FILE|ADDRESS|NAME_PATTERN]
            [--score SCORE]
            [--notes TEXT]

    The submitting worker must currently claim the function; use claim
    before this command. Without --file, the client first resolves the
    candidate from the local src directory. If no candidate is found, it
    reads source code from standard input. The server returns the verified
    score, status, flags, and reason.

export
    Ask the server to export the project's function data to a pseudo.jsonl
    path. The path is interpreted on the server, not on this computer. It
    must name an existing server-side path, and the operation may require
    server privileges.

        ./rcr-client export PROJECT PSEUDO_JSONL_PATH


MANUAL PULL, CHECK, AND SUBMIT WORKFLOW
---------------------------------------

The pull command creates the function-file folders, but it does not prepare
the local-check prerequisites described under verify. The example below
uses function 001ff100 in project mcpe0132_ax86:

    1. Pull the project files:

           ./rcr-client pull mcpe0132_ax86

    2. Claim the function with your worker:

           ./rcr-client claim mcpe0132_ax86 001ff100

    3. Edit the candidate source:

           out/mcpe0132_ax86/match/src/001ff100.cpp

    4. Optionally check it locally:

           ./rcr-client verify mcpe0132_ax86 001ff100

       This step requires the prepared source-checkout prerequisites listed
       under verify. In a standalone package, skip it and use submit for the
       authoritative server-side compile and score.

    5. Submit the candidate:

           ./rcr-client submit mcpe0132_ax86 001ff100

    6. If the function is still claimed after submission, release it:

           ./rcr-client release mcpe0132_ax86 001ff100

       An exact server-side match is released automatically.

    7. Inspect the result:

           ./rcr-client list mcpe0132_ax86 --status matched


FILES AND SECRETS
-----------------

Worker configuration is stored under ~/.rcr/ (or RCR_HOME). Provider API
keys and worker tokens stay on your computer. Do not paste them into chat,
commit them to source control, or include them in bug reports.

A standalone package uses the directory where you run the client as its
workspace. A source checkout uses the checkout root as its workspace.
Project files and local results are stored under out/PROJECT/ in that
workspace. Toolchains are downloaded separately and are not included in this
archive.


HELP
----

List top-level commands and global options:

    ./rcr-client --help

Show the complete options for one command:

    ./rcr-client COMMAND --help
