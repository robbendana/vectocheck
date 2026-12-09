"""Module entry point for `python -m vectocheck_dashboard`."""
from __future__ import annotations

from .dashboard_server import main

if __name__ == "__main__":
    raise SystemExit(main())
