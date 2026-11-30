"""Executable regression-test generators for HTTP/browser-observable (dynamic) findings.

One module per framework. Every generated test asserts only the *secure* behaviour, is
loopback-only (refuses any other host at run time), carries provenance, and never touches
application source. ``common`` holds the finding -> assertion-spec mapping, the loopback
guard and toolchain discovery shared by all frameworks.
"""
from __future__ import annotations

from . import common, junit, playwright, schemathesis

# framework -> module with render(spec, ctx) / run(test, base_url, tools)
WEB_FRAMEWORKS = {"schemathesis": schemathesis, "playwright": playwright, "junit": junit}
NOT_EXECUTABLE = {
    "xctest": "XCTest needs macOS + Xcode (iOS/macOS simulator); not executable on this host, so no test is generated "
              "(a template that cannot be run and verified red/green would be unverifiable)",
    "espresso": "Espresso needs the Android SDK, an emulator/device and the app under test; not executable here, so no "
                "test is generated (it could not be verified red/green)",
}
__all__ = ["common", "WEB_FRAMEWORKS", "NOT_EXECUTABLE"]
