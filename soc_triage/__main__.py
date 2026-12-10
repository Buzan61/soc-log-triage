"""Module execution entry point for `python -m soc_triage`."""

import sys

from soc_triage.cli import main

if __name__ == "__main__":
    sys.exit(main())
