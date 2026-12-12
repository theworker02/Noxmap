# Changelog

## Unreleased

- Expand clean-room target semantics to bounded IPv6 CIDRs and IPv6 CIDR
  exclusions, and correctly bracket IPv6 literals for TCP resolution.
- Share IPv6-aware socket target formatting across the scanner, `noxcat`, and
  `noxping`, so every TCP companion accepts IPv6 literals.
- Accept multiple hostname/IP/CIDR target specifications alongside an `-iL`
  inventory in native and compatibility scans, with one combined 256-target cap.
- Add a no-connection `-sL` compatibility target-review mode with Noxmap normal,
  XML, grepable, JSON, and `-oA` bundle output.
- Add format-safe `--append-output` for normal and grepable compatibility reports;
  reject XML, JSON, and all-format bundles that would become invalid when appended.
- Add `--exclude-ports` after explicit or maintained profile selection for native
  and compatibility TCP-connect scans, rejecting empty final selections.
- Add compatibility `--reason` normal-report labels for conservative TCP-connect
  outcomes without claiming packet-level evidence.

- Add an original Noxmap wordmark, editable architecture and lifecycle SVG
  diagrams, verified-fact README badges, and a visual-capture policy.
- Expand Noxmap's original safe service-identification layer with banner-first
  FTP, SMTP, POP3, IMAP, VNC, and AMQP recognition plus bounded capability
  queries where a protocol requires an initial request.
- Preserve printable, length-bounded service evidence in normal, XML, and JSON
  reports, with XML attribute escaping for evidence.
- Extract optional product/version observations from untrusted banners only when
  a compact protocol-specific form makes that attribution unambiguous.
- Add `-oA <prefix>` for a one-scan normal, XML, grepable, and JSON report
  bundle, including valid multi-host XML under Noxmap's documented schema.
- Persist completed desktop scans through the existing local snapshot store and
  expose a current-target history view in the Scan workspace.
- Add durable snapshot-store round-trip coverage and human-friendly relative
  capture times in the desktop history table.
- Preserve resolved addresses in new local snapshots while retaining support
  for earlier address-less records; align local API snapshot responses with the
  documented report JSON schema.
- Add Noxmap compatibility `--open` report filtering for concise inventories
  without changing the bounded TCP collection behavior.

## Unreleased

- Wire bounded IPv4 CIDR and Nmap-style `-iL` inventory input into `scan` and compatibility TCP-connect scans.
- Document the 256-target ceiling and keep continuous monitoring scoped to one target per process.
- Add exact-host and IPv4-CIDR exclusions through `--exclude` and `--excludefile`.
- Add Noxmap's line-oriented `-oG` report and document the supported compatibility command subset.
- Add Noxmap-maintained fast (`-F`) and bounded `--top-ports` TCP profiles, with explicit `-sV` service identification in compatibility mode.
- Add an optional native Rust desktop binary with a real scan form and live port-result table.
- Add bounded TCP host discovery through the `-sn` compatibility option and document its transport limitations.
- Add an original desktop design-direction visual and refine the native desktop Scan workspace.
- Add `diff` for comparison of the two latest Noxmap snapshots, including added and removed port inventory entries.
- Add `noxcat`, an original bounded TCP diagnostic companion client for authorized checks.
- Add `noxping`, a bounded TCP reachability and timing companion utility.
- Add a stable JSON report schema with native `--json` and compatibility `-oJ` output.
- Add versioned `.noxbaseline` desired-state audits for open and closed TCP-port expectations.

## 0.1.0 — 2026-11-20

- Established the clean-room Rust scanning core.
- Added bounded TCP connect scanning, port parsing, service evidence, and
  structured normal, JSON, and XML reports.
- Added persistent local monitoring, capability-scoped scripts, local API,
  conservative OS evidence, and platform topology adapter boundaries.
- Added target-list parsing, bounded IPv4 CIDR expansion, and TCP discovery.
- Added original Noxmap branding and upstream relationship documentation.

## Release policy

Noxmap releases represent independently built Rust artifacts only. Upstream
Nmap releases, binaries, scripts, service data, and licensing remain upstream
material and are not republished as Noxmap artifacts.

