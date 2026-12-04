# Report Format

Every run writes one `ReportModel`, built once in `nasa-report` from the
raw scan results, and rendered to up to three formats so they can never
disagree with each other. Which formats get written is controlled by
`--formats` (default `html,csv,json`); where they land is `--output-dir`
(default `nasa-report`).

## `report.html` — the dashboard

A single self-contained HTML file (no external CSS/JS to carry around —
open it straight from a file share or email it). Sections:

- **Executive summary** — hosts scanned, shares discovered, how many of
  those shares carry at least one excessive-privilege ACE, and a findings
  count broken down by triage severity (Black/Red/Yellow/Green).
- **Excessive-privilege share table** — one row per offending ACE: host,
  share name, backing path, the offending principal (`Everyone`, `Domain
  Users`, etc.), whether it grants read and/or write, and whether the ACE
  came from the share-level security descriptor or the NTFS security
  descriptor on the share's filesystem root (`Share` vs `NTFS` — the two
  are collected and reported separately because a share can look locked
  down at the share level while the underlying NTFS ACL is wide open, or
  vice versa).
- **Findings table** — one row per triage result: host, share, full UNC
  path, the rule name that produced it, its triage level, and a preview
  of the matched content truncated to 200 characters. The preview is
  capped deliberately — the report never embeds a full file's contents,
  only enough to decide whether it's worth pulling the actual file.
- **Per-host breakdown** — hostname, DNS name and OS string (if AD
  discovery returned them), share count, how many of those are
  excessive-privilege, and finding count, one row per host.

This is what you open first during triage. Sort/scan by triage severity
in the findings table, then cross-reference the share each finding is
in against the excessive-privilege table — a Black finding sitting in a
share that's also `Everyone`-readable is your highest-priority lead.

## CSV files

Four files, one per report table, all serialized from the same model:

- `executive-summary.csv` — one row: `hosts_scanned`, `shares_discovered`,
  `shares_with_excessive_privileges`, `findings_black`, `findings_red`,
  `findings_yellow`, `findings_green`.
- `excessive-privilege-shares.csv` — one row per offending ACE: `host`,
  `share`, `path`, `principal`, `read`, `write`, `acl_source`
  (`Share`/`Ntfs`).
- `findings.csv` — one row per finding: `host`, `share`, `path`,
  `rule_name`, `triage`, `snippet` (the same 200-character preview as the
  HTML report).
- `hosts.csv` — one row per host: `host`, `dns_name`,
  `operating_system`, `share_count`, `excessive_share_count`,
  `finding_count`.

These exist for filtering/sorting in a spreadsheet, or as input to
whatever reporting pipeline you already run engagement findings through.
They carry the identical data the HTML dashboard renders — nothing is
summarized away or added in one format but not another.

## `report.json`

The full `ReportModel`, serialized with `serde_json::to_string_pretty`,
as one file: the executive summary plus all three detail tables (the
same structures the CSVs serialize, just nested as JSON rather than
flattened to rows). This is the format to reach for if you're feeding
`nasa`'s output into another tool or script rather than reading it by
eye — it's a complete, structured snapshot of everything the HTML/CSV
outputs show, with nothing format-specific lost.

## Reading triage levels during an engagement

- **Black findings** are the ones you act on immediately and report up —
  they represent a credential or secret that, if real, is an immediate
  path to further compromise (a private key, an NTDS.DIT dump, a
  password-manager vault file). Pull the actual file and confirm by hand;
  `nasa` tells you where to look, it doesn't validate the secret for you.
- **Red findings** need a human to read them — they're often real but
  sometimes a false positive (a `password=` pattern in a comment, a test
  fixture, a certificate that legitimately shouldn't have a private key
  bundled but sometimes does for internal tooling reasons).
- **Yellow findings** are worth a pass once you've cleared the Black/Red
  queue — they tend to be high-volume and low-hit-rate (every `.bak` file
  on a file server, for instance), so triage them in bulk rather than one
  at a time.
- **Green findings** generally aren't emitted at all in the default rule
  set — `Green` triage in `default-rules.toml` is used on `Discard`
  rules, which by definition never reach `Snaffle` and so never produce a
  `Finding`. If you see Green findings in a report, it's because a custom
  rule set (`--rules`) chose to `Snaffle` something at that level.

Cross-reference findings against the excessive-privilege share table: a
finding in a share nobody but a specific service account can read is
lower priority during an engagement than the identical finding sitting in
a share that `Domain Users` can read.
