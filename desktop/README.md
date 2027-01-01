# RASK Desktop 0.3.0 — Obsidian Surface

**Rapid Attack Surface Keeper** — Find the risk before they do.

## What changed
- Real geographic continents projected onto the rotating 3D globe; no dot after RASK.
- Pure-black, white and red desktop theme.
- Default **All-in-one surface audit** runs the validated observational checks together from an authorized URL: transport, TLS, response headers, cookie flags, observed CORS consistency, version disclosure hints, HTML forms, mixed-content and external script references, and same-page input/link inventory.
- Explicit per-run coverage lists tested, observed, limited and untested categories. A result is not proof of overall security.
- The separate SQL injection lab diagnostic remains available on supported training labs. Other active legacy modules are gated; blind and UNION SQL injection, XSS, IDOR, file inclusion, command injection and other application behavior are not automatically validated by the all-in-one profile.
- No link crawling, form submission, login automation, service scanning, CVE verification, database data retrieval or other exploit validation in the combined profile.

## Development and updates

Keep one Git checkout at `D:\PROJECTS\RASK`. The desktop folder is tracked; ignored data, downloads, builds and caches must never be pushed. Commit/review changes on GitHub, merge reviewed changes to `main`, and use the in-place updater:

```powershell
cd D:\PROJECTS\RASK\desktop
.\Update-RASK.ps1 -Preview
```

The updater only fast-forwards a clean checkout, backs up local workspace data, installs locked dependencies and launches a preview. It does not reset or delete local files. To build the same-installation update and open its local installer on request:

```powershell
.\Update-RASK.ps1 -Install
```

For a brand-new local build, `Build-RASK.ps1 -Preview` launches the developer preview, and `Build-RASK.ps1` creates the versioned Windows installer. Close RASK before updating, building or installing. The installed application continues to use the same local workspace. A new installer is not prebuilt here; the GitHub repository must be connected, the changes merged and the Windows build tested. Automatic signed in-app updates require release publishing and code signing; this workflow is currently a developer source updater rather than automatic in-app update installation.

## All-in-one scan boundaries

All-in-one means all *implemented observational* checks in the selected profile, not every vulnerability in existence. Enter an exact URL you are authorized to assess and confirm its scope. This profile performs one bounded GET; linked destinations are inventoried without visiting them. HTML samples are capped and response body/cookie contents are not persisted. Observations and policy signals remain candidates until manually validated.

SQL lab diagnostics are separately restricted to local loopback and individual HTTPS Web Security Academy lab origins. Input selection and explicit confirmation are required. A potential error signal is not proof of injection, and a negative diagnostic does not rule it out.

Geographic outlines: Natural Earth 1:110m land features via world-atlas 2.0.2. See assets/GEOGRAPHY-LICENSE.txt.
