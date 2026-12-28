"""Allow running MuhaiminX via `python3 -m muhaiminx`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
