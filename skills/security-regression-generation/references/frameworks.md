# Frameworks

| Framework | Support via CLI | Notes |
|---|---|---|
| pytest | executable | static/file-level and unit assertions run offline |
| Playwright | experimental, executable (loopback only) | CLI generates header/cookie/DOM-sink tests for a loopback app; needs a user-space Playwright toolchain; login flows are not generated |
| Schemathesis | experimental, executable (loopback only) | tests only the documented operation from OpenAPI (unauthenticated access, CORS, nosniff); never production; no heavy fuzzing |
| JUnit | experimental, executable for HTTP findings (loopback only); otherwise manual | JUnit 5 + `HttpClient` tests for API findings; for Android/JVM config findings assert manifest or config values in plain unit tests |
| XCTest | manual | iOS: parse Info.plist/entitlements in a unit test; UI tests need a simulator |
| Espresso | manual | Android UI/intent tests on an emulator, lab only |

Guidance for manual frameworks: prefer tests that read build artifacts (manifest, plist, config) because they are fast and offline; use UI tests only when behavior is runtime-only. Name tests `test_<FINDING-ID>_<behavior>`. Keep fixtures synthetic.

CLI: `security-skills regression generate --results results.json --finding FIND-001 --framework pytest --output-dir ./security-regression`.
