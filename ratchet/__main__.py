"""`python -m ratchet ...` — same entry point as the `ratchet` console script."""

import sys

from ratchet.cli import main

if __name__ == "__main__":
    sys.exit(main())
