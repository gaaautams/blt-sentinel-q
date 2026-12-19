"""Entry point: `python main.py` runs the demo; see `python main.py --help`
via the package CLI (`python -m blt_sentinel_q --help`) for subcommands:
demo, check, queue list/approve/reject, report, export.
"""

import sys

from blt_sentinel_q.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:] or ["demo"]))
