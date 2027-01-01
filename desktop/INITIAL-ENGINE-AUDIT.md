# Initial engine audit — original source at commit 9f40da9

This is a static baseline review, not a full security audit or confirmation of working vulnerability detection.

## What is present

The archive contains 17 scan categories plus a reporter. All 17 are included in CLI options and the `scan_single_target` dispatcher; newer scanners are imported lazily. The apparent eight-import limitation was not a missing-dispatch issue.

## Findings in the implementation

| Priority | Issue | Impact / required work |
|---|---|---|
| High | The DVWA helper automatically runs when a URL contains `127.0.0.1` or `dvwa`, uses default credentials, and attempts to set the security level to low. | Remove implicit authentication and configuration changes from general scan workflows. Sandbox lab-only flows. |
| High | Several active checks send mutation-capable requests or probe other resources. | Review individual request methods, permission boundaries, redirects, rate limits and side effects before enabling in GUI. |
| High | The HTML reporter inserts target URLs and finding data directly into generated markup. | Treat all evidence as untrusted text. Replace report rendering with escaped output; never load legacy HTML as trusted desktop content. |
| High | The current count includes reconnaissance records such as subdomain inventories in a vulnerability total. Severity totals only account for XSS, SQLi, CMDi and LFI. | Define a typed result schema that distinguishes observations, candidates and confirmed findings; normalize severity and confidence across categories. |
| Medium | Legacy HTML reporting covers only XSS, SQLi and reconnaissance. The terminal reporter returns a filename without writing it. | Add complete exporters and verify exported file existence. |
| Medium | The original scanner dependencies are pinned to old versions and no automated regression tests were supplied in the archive. | Audit dependencies and build controlled positive/negative fixtures for every module before enabling it. |
| Medium | The desktop prototype is separate from the Python engine. | Gate legacy modules until their interfaces, scope and repeatability are validated. |

## Desktop foundation coverage

- The new read-only baseline checks observed HTTP configuration and certificate expiry. It uses one exact URL, no redirect follow and no response body retention.
- Every automatically detected policy absence is an unverified candidate. A header being absent does not establish exploitability; header presence does not prove correct policy configuration.
- Findings persist locally, deduplicate by target and rule, and reopen if seen again after remediation. Manual status changes and findings are supported.
- Legacy JSON import keeps counts as observations, not vulnerabilities.

## Next engineering milestone

Define the legacy module contracts, test them against controlled applications, enforce per-target scope and explicit scan profiles, and enable individually reviewed read-only capabilities before any state-changing test is considered. Then expand the reporting and installer hardening.
