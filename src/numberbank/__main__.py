"""Allow execution via `python -m numberbank`."""

from numberbank.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
