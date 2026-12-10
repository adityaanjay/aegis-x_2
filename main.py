#!/usr/bin/env python3
"""AEGIS-X ULTIMATE entrypoint.

Usage examples:
    python main.py scan --target http://localhost:8000
    python main.py scan --target http://localhost:8000 --depth 8
    python main.py scan --target http://localhost:8000 --i-am-authorized
    python main.py crawl --target http://localhost:8000
    python main.py endpoints --target http://localhost:8000
    python main.py fingerprint --target http://localhost:8000
    python main.py parameters --target http://localhost:8000
    python main.py findings --latest
    python main.py testcase --finding FND-xxxxxxxxxxxx
    python main.py report --latest --format html
    python main.py history --compare
    python main.py modules list
    python main.py modules info sqli-error-based
"""
import sys


def _friendly_import_error(exc: ModuleNotFoundError) -> None:
    missing = (exc.name or "").split(".")[0]
    deps = {
        "rich": "python3-rich (Debian) / pip install rich",
        "pydantic": "python3-pydantic (Debian) / pip install pydantic",
        "httpx": "python3-httpx (Debian) / pip install httpx",
        "bs4": "python3-bs4 (Debian) / pip install beautifulsoup4",
    }
    hint = deps.get(missing, f"pip install {missing}" if missing else "")
    print(f"Missing dependency: {exc.name}", file=sys.stderr)
    if hint:
        print(f"Install it with: {hint}", file=sys.stderr)
    print(
        "Note: inside Termux proot Debian use `python3` (the bare `python` is the "
        "Termux interpreter without these packages). Inside proot, run:\n"
        "    apt install python3-pydantic python3-httpx python3-rich python3-bs4\n"
        "or: pip install -e .",
        file=sys.stderr,
    )
    sys.exit(1)


try:
    from aegis.cli.app import main
except ModuleNotFoundError as exc:
    _friendly_import_error(exc)

if __name__ == "__main__":
    sys.exit(main())
