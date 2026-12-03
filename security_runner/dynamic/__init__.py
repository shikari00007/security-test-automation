"""EXPERIMENTAL, lab-only dynamic testing. This is the only package that opens network sockets.

Imported lazily by the `dynamic` CLI subcommand; the static runner never imports it (tested).
See docs/dynamic-testing.md for the safety rules and limits.
"""
