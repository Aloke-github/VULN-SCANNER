# Security and responsible use

RASK is a development security assessment tool, not certified security assurance. Scan outputs are potential findings until reviewed. Only use it on systems that you own or have permission to assess.

Do not post private target URLs, credentials, cookies, response bodies, personal data or unredacted scan reports in public issues. For a security vulnerability in RASK itself, use GitHub private vulnerability reporting if the repository has it enabled, or contact the maintainer privately. Ordinary reproducible bugs can be reported with sanitized local test fixtures.

When proposing a scanning module, document its request budget, scope validation, expected effects, limitations, positive/negative tests and failure behavior. No automatic state-changing or authentication attempts should occur without explicit lab-specific authorization.
