#!/usr/bin/env python3
"""Vindex CLI launcher.

Entry point kept in the project root for direct execution:

    python run.py scan --db-uri "sqlite:///target.db"

Equivalent to the installed ``vindex`` console script.
"""

from vindex.cli import app

if __name__ == "__main__":
    app()
