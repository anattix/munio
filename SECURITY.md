# Security Policy

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

- **Primary channel:** GitHub Private Vulnerability Reporting (GHSA) on `anattix/munio`.
- **Direct contact:** `0x@romainwager.com` (PGP key fingerprint `EACCF763B30C0E738D3C51170A0B32E96FB31A79`).

## Disclosure & Embargo Handling

1. Acknowledgment target: within 48 hours of receipt.
2. Embargoed fixes are developed in a private GHSA fork without exposing unpatched details in
   public checks or comments (`ADR-0002`).
3. Actively exploited or embargoed fixes may use the `EMERGENCY-SEC` expedited review path: at
   least `1` of `2` independent maintainer reviews (`emergency_pre_merge_reviews = 1`) plus signed
   `security` authorization before merge, with the remaining independent review completed within
   a mandatory 72-hour deadline (`ADR-0002-A1`).

## Supported Versions

No production product release has been cut yet (`governance/compatibility.toml`). Once `0.1.0`
ships, Munio maintains wire and API compatibility across the last three `0.1.x` releases and at
least 180 days.
