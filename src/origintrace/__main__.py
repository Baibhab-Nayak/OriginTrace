"""Entry point for running OriginTrace as `python -m origintrace`."""

import sys

from origintrace.cli import main

if __name__ == "__main__":
    sys.exit(main())
