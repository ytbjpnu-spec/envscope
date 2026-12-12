"""Allow running envscope via `python -m envscope`."""

from envscope.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
