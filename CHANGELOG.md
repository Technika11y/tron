# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0-alpha] — 2026-11-30

### Added
- `unknown-zone` verdict (`? BLIND`): traffic referencing a zone the policy never declared is a blind
  spot, not quietly "unsanctioned".
- `--fail-on-blind`: exit 1 on blind-spot traffic too.
- Contract tests against a vendored kitchen-microsegmenter example policy.

### Changed
- **An up-tier flow is sanctioned only if it is an audited exception** (`audited_exception: true`),
  the same rule kitchen-microsegmenter enforces. Before, merely listing `iot→pos` made that traffic
  "sanctioned" in tron while the microsegmenter refused to generate any rules for the policy.

### Fixed
- Unreadable policy or observations exit 2 with a message instead of a traceback.
- Observed traffic's protocol is normalised (`TCP` → `tcp`, `null` → `tcp`); a policy flow's protocol
  must be what kitchen-microsegmenter accepts (`tcp`, `udp` or omitted), or it isn't sanctioned.
- Protocol was ignored: a `udp/443` connection matched a `tcp/443` sanction, so traffic the firewall would drop was reported as sanctioned. The sanction key now includes `proto` (default `tcp`, matching kitchen-microsegmenter), and output shows `port/proto`. Found by the new contract test.

## [0.1.0-alpha]

### Added
- Initial pre-alpha release. The README status table is the authoritative list of what works,
  what is heuristic, and what is not built.
