"""Vulnerable regression fixture: python3 vulnerable_app.py --port N (loopback only)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app_core import serve  # noqa: E402

if __name__ == "__main__":
    serve(False)
