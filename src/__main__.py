"""``python -m src``: run the command-line entry point."""

from src.cli import main

if __name__ == "__main__":   # importing the package (tests walk every module) must not run the CLI
    raise SystemExit(main())
