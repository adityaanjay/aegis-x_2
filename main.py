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

from aegis.cli.app import main

if __name__ == "__main__":
    sys.exit(main())
