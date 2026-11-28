"""Short launcher for the rcr CLI.

Run from this directory::

    python rcr.py work mcpe012_x64 40005f10 --debug --once --test
    python rcr.py verify mcpe012_x64 40005f10
    python rcr.py shortcuts

`python -m rcr.cli <short> ...` works too; the shortcuts live in the CLI so
both entry points share them.
"""
from __future__ import annotations

import sys

from rcr.cli import main


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
