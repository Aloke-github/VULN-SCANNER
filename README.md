# RASK — Rapid Attack Surface Keeper

**Find the risk before they do.**

RASK is an open-source Windows desktop security-assessment and findings-management project for explicitly authorized environments. It combines a local workspace, scoped assessment profiles, risk review, and reporting. The project is maintained by Aloke-github and released under the MIT license.

## Current development version

**v0.3.0 — Obsidian Surface**

- Windows 11 desktop application built with Electron, React, and TypeScript.
- Pure-black, white and red interface with a rotating geographical globe.
- All-in-one surface profile: one bounded HTTP response assessment combining transport, TLS, security headers, cookies, observed CORS policy, technology disclosure hints, HTML forms, resource references, and same-page input inventory.
- Separate bounded SQL-injection diagnostic for explicitly authorized loopback or individual Web Security Academy training labs.
- Findings tracker, review status, recurring-candidate tracking, scan coverage/history, JSON and CSV exports.
- Local data storage. The source repository does not contain your findings or target data.

**Coverage limitation:** All-in-one means all implemented observational checks, not all vulnerability classes. A candidate does not establish exploitability. The profile does not crawl linked pages, submit forms, run authenticated tests, validate CVEs, execute exploit chains, or guarantee detection of known or unknown vulnerabilities. Original Python modules are retained for controlled validation and are not enabled automatically in the desktop application.

## Build on Windows 11

Prerequisites: Git, Node.js 24, and PowerShell.

Clone the repository into your chosen development path, then run:

```powershell
cd RASK\desktop
.\Build-RASK.ps1 -Preview
```

To generate the Windows x64 installer:

```powershell
.\Build-RASK.ps1
```

Installers are created under `desktop\release\`. Locally built installers are unsigned until release signing is configured. Use only software from a verified source; do not disable OS protections.

## In-place updates

Use the same project checkout and installed application rather than deleting or replacing the source folder. Reviewed changes are merged into `main`. Retrieve them with:

```powershell
cd RASK\desktop
.\Update-RASK.ps1 -Preview
```

Use `-Install` to build and open the new locally built installer after confirmation. The updater requires a clean checkout and only fast-forwards from the expected GitHub repository; it backs up workspace data before updating. Signed in-app release delivery is a future milestone.

## Development

`desktop/` contains the maintained Windows desktop application and automated tests. The original Python scripts, modules and payload files are preserved for audit and controlled lab testing. They are not invoked by the current desktop application. See [desktop/README.md](desktop/README.md) for assessment coverage and [desktop/VERIFICATION.md](desktop/VERIFICATION.md) for test results.

Use this project only on systems you own or have explicitly been authorized to assess. Contributors must test in local fixtures or approved training labs, not unrelated production services.

## License and attribution

MIT (see [LICENSE](LICENSE)). Geographic land outlines derive from Natural Earth via world-atlas; see [desktop/assets/GEOGRAPHY-LICENSE.txt](desktop/assets/GEOGRAPHY-LICENSE.txt).
