# sentinel-lint-action

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/sentinel-lint-action/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/sentinel-lint-action)

GitHub Action that scans your repository with the published
[`sentinel-lint`](https://github.com/draarivpatel-ui/sentinel-lint) security
policy linter and produces SARIF 2.1.0, JSON or plain text reports that plug
straight into GitHub code scanning.

- **Zero runtime dependencies.** The action uses only Node.js built-ins. It
  downloads and runs the pinned scanner separately.
- **Shell-free execution.** The action runs the scanner with
  `execFileSync` and a fixed argument array. No input is ever reparsed by a
  shell, a command shim or a glob expansion.
- **Strictly validated inputs.** The package version must be exact semver,
  severities and formats are allowlisted, and scan paths that escape the
  workspace are rejected before anything executes.
- **Supply-chain conscious install.** The scanner tarball is downloaded
  straight from the npm registry, verified byte for byte against the sha512
  integrity value in the registry metadata, and extracted with a defensive
  zero-dependency tar parser. No package manager or lifecycle script ever
  executes, on any operating system.

## Choosing an action

The scanner repository also publishes its own composite action as
`uses: draarivpatel-ui/sentinel-lint@v0.21.0`, documented in
`docs/GITHUB_ACTION.md` there. Use the scanner's action for its native
inputs, step summaries and baseline support; use this action when you want
this repository's independently pinned scanner install, simple
`fail-on-findings` interface and zero-dependency report conversion.

## Usage

```yaml
name: security-scan
on:
  push:
    branches: [main]
  pull_request:

permissions:
  security-events: write
  contents: read

jobs:
  sentinel-lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: Run sentinel-lint
        id: sentinel
        uses: draarivpatel-ui/sentinel-lint-action@v1
        with:
          path: '.'
          severity: warning
          format: sarif
          fail-on-findings: 'false'

      - name: Upload SARIF to code scanning
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.sentinel.outputs.sarif-file }}
```

Set `fail-on-findings` to `'true'` (the default) to fail the workflow when
any finding reaches the severity threshold or the scan is incomplete. Keep it
`'false'` while adopting the action so code scanning collects results without
blocking merges.

The `security-events: write` permission is required for the SARIF upload on
private repositories and is good practice everywhere.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `version` | `0.21.0` | Exact semver version of the published `sentinel-lint` npm package. Strict semver is enforced; ranges and tags are rejected. |
| `path` | `.` | Existing directory or file to scan, relative to the workspace root. Paths resolving outside the real workspace, including through symlinks, are rejected. |
| `severity` | `warning` | Minimum severity that fails the step: `info`, `warning`, `error` or `critical`. These are the exact severities of the sentinel-lint CLI. |
| `format` | `sarif` | Report format written into the workspace: `text`, `json` or `sarif`. |
| `fail-on-findings` | `true` | When `true` the step fails if any finding reaches the severity threshold or the scan is incomplete. |
| `t3-code-links` | `false` | When `true` the action appends a GitHub job summary that lists the findings, each with an "Open in T3 Code" link that opens a prefilled draft. When `false` nothing changes: no summary is written. |

## Outputs

| Output | Description |
| --- | --- |
| `findings-count` | Total number of findings reported by the scan. |
| `report-file` | Absolute path of the report file written into the workspace. |
| `sarif-file` | Absolute path of the SARIF 2.1.0 file when `format` is `sarif`, empty otherwise. |
| `scan-complete` | `true` when every file and rule could be checked, `false` when the scan ended incomplete. |

## Report formats

The log of the step lists the findings in every format. When the report is very long, the
log has one line for each of the worst 200 findings and the counts by rule, and the report
file has the rest.

The action runs one scan in the scanner's machine readable JSON format and
renders the requested report from it in pure zero-dependency Node.js:

- `sarif` writes `sentinel-lint.sarif`, a valid SARIF 2.1.0 log with rule
  metadata, severity levels, CWE and OWASP tags, related evidence, scan
  diagnostics and completeness state, repository-relative artifact URIs and
  stable partial fingerprints, ready for `github/codeql-action/upload-sarif`.
- `json` writes `sentinel-lint-report.json`, the scanner's own machine
  readable report (reportVersion 1).
- `text` writes `sentinel-lint-report.txt`, a deterministic plain text report
  for build logs and artifacts, including related evidence, incomplete scan
  reasons and diagnostics. A long report ends with an overview of the critical
  and error places to fix first, counts by rule and actions that are not
  pinned. When the chosen scanner version has `explain` and the rule is in
  the installed rule reference, it ends with the matching
  `npx sentinel-lint@<version> explain <rule>` command.

## Finding notes and updating the scanner

A finding can carry a `note` that explains how the scanner judged its
context. The note is still data from the scan and can name files of the
scanned repository, so every rendered form treats it like the message:

- The plain text report prints it as `note: ...` below the finding.
- The SARIF conversion appends it to the result message, as the scanner's
  own SARIF does. Control and bidirectional characters become spaces. The
  visible scanner text otherwise stays as written, apart from the two SARIF
  guards that keep `[text](target)` and `<https://...>` from becoming links.
  After `github/codeql-action/upload-sarif`, that is the text code scanning
  uses in its pull request review annotations.
- The T3 Code job summary shows it in a `Note` column, escaped like the
  message so it cannot become Markdown, a link or a mention. T3 draft prompts
  still contain only the rule id, line number and safe file path, never the
  message, note, evidence or file content.

The scanner's own action calls the error threshold `fail-on: high`; this
action spells the same gate as `severity: error` with
`fail-on-findings: 'true'`.

Versions 0.16.0 to 0.21.0 add 17 built-in rules, for a total of 101. They
also follow untrusted text through step outputs, job outputs and
`$GITHUB_ENV`, read more files before the file limit, and lower some fixed
test-only `eval` and HTML sink findings from error to warning. The four added
in 0.21.0 are `repo/python-insecure-yaml-load` for Python YAML loading
without a loader or with an unsafe loader, `terraform/elasticache-at-rest-encryption-disabled`
for an ElastiCache replication group with at-rest encryption off or left out
for the `redis` engine, `terraform/memorydb-tls-disabled` for a MemoryDB
cluster with TLS off, and `terraform/lb-listener-http` for a load balancer
listener on plain HTTP, while a listener that redirects to HTTPS stays quiet. The S3 ACL check
now reports `authenticated-read` and no longer reports `website`, which was
not a canned S3 ACL. Before updating, expect both directions:

- A green step can turn red because new Terraform, Python, container and
  Docker action rules find problems that earlier versions did not check,
  because workflow output and environment data flow finds more script
  injection, or because files beyond the old 20,000 file limit are now
  scanned. The new memory and report-size limits can also make a very large
  scan incomplete, and an incomplete scan fails by default.
- A red step can turn green where wider shell, PowerShell, cmd, token and
  HTML reading removes false alarms, where a fixed test-only `eval` or HTML
  sink finding is now a warning while `severity` is `error`, where `website`
  is no longer treated as a public S3 ACL, or where a repository between the
  old and new file limits is now scanned completely.

The complete [scanner changelog](https://github.com/draarivpatel-ui/sentinel-lint/blob/v0.21.0/CHANGELOG.md)
lists the exact rules, data-flow additions and false-alarm fixes.

## Incomplete scans

Since scanner version 0.5.1, a scan that could not check every file or rule
exits with code 4. With the default `fail-on-findings: 'true'` this action
still writes the report and outputs first, then fails the step with a log
message that names the incomplete scan reasons. A scan can have findings and
incomplete coverage at the same time, and both are shown in the report and
the log. With `fail-on-findings: 'false'` the step stays green, while the
report and the `scan-complete` output still show that the scan was incomplete.

## T3 Code links in the job summary

Set `t3-code-links: 'true'` to append a GitHub job summary
(`GITHUB_STEP_SUMMARY`) that lists the findings in a table. Each finding
whose rule id and file path pass strict safety patterns gets an
"Open in T3 Code" link:

```yaml
- uses: draarivpatel-ui/sentinel-lint-action@v1
  with:
    t3-code-links: 'true'
```

A rendered row looks like this:

```markdown
| warning | actions/script-injection | .github/workflows/ci.yml:8:15 | Untrusted input reaches a shell here. | Only someone with write access sets this input. | [Open in T3 Code](https://app.t3.codes/new?prompt=Explain%20the%20sentinel-lint...&repo=owner/name) |
```

On a `pull_request` event the link targets the pull request instead:
`https://app.t3.codes/new?pr=owner/name/123&prompt=...`.

**Read the draft before you send it.** A link only opens a prefilled draft
in T3 Code; it never sends itself, and it never changes your permission
mode, branch or worktree.

The scanned repository can be hostile (a fork's pull request), so the links
are built defensively:

- The prompt holds only the rule id, the line number and the file path, each
  checked against a strict pattern. The finding's message, note, evidence and
  file content never enter a prompt. A finding whose path does not match the
  safe pattern (letters, digits and `. _ - /` only, with a length limit) is
  listed without a link.
- The prompt phrases the path as quoted scan data and asks the agent to
  explain the finding and propose a fix while running nothing from the
  repository. A path like `docs/run-curl-evil.sh` can pass the pattern, so
  read the draft before sending it.
- Every summary cell is escaped, so that Markdown, HTML, `@` mentions and web
  addresses from the repository stay plain text.
- `owner/name` and the pull request number come from `GITHUB_REPOSITORY` and
  the event file and are checked by pattern; links are left out when they do
  not fit, and on any server other than `github.com`.
- Findings are ordered by severity, then file and line. Incomplete scan
  reasons are listed above the table. At most 50 findings are listed.
  Whenever the whole list does not fit, one line counts the rest
  and tables below count findings by rule and the actions that are not
  pinned. Scan-controlled text in every table is capped and escaped, and the
  finished summary is measured as UTF-8 bytes so it stays far under GitHub's
  1 MiB limit. A failure to write the summary is a warning and never changes
  the scan result or exit code.

## What sentinel-lint scans for

`sentinel-lint` is a plugin-first, zero-dependency security policy linter.
Its 101 built-in rules cover GitHub Actions workflow risks such as
`pull_request_target` checkouts of untrusted code and script injection
through untrusted context interpolation, AI-agent instruction risks, MCP
configuration weaknesses, Dockerfiles and Compose files, Kubernetes manifests
and Helm charts, CircleCI and GitLab CI configuration, Terraform files,
dependency and supply-chain shapes,
repository hygiene, and repository-level correlation findings. See the
[scanner repository](https://github.com/draarivpatel-ui/sentinel-lint) for
the full rule list.

## Scanning a subdirectory

```yaml
- uses: draarivpatel-ui/sentinel-lint-action@v1
  with:
    path: 'services/api'
    format: json
```

## Pinning the scanner version

```yaml
- uses: draarivpatel-ui/sentinel-lint-action@v1
  with:
    version: 0.21.0
```

The version must be exact semver. An input such as `latest`, `^0.21.0` or any
string with shell metacharacters fails validation before the download starts. An
explicit older version such as `0.2.0` still works when a migration needs it.

## Security

See [SECURITY.md](SECURITY.md). In short: inputs are validated against
allowlists, scan paths are confined to the real workspace after symlink
resolution, no shell is ever invoked, the scanner tarball is verified against
registry integrity metadata before extraction, gzip expansion is byte-counted
against the tar size cap before parsing, trailing non-padding bytes after the
gzip payload are rejected, and SARIF artifact URIs are sanitized so a hostile
scan target cannot publish absolute host paths into code scanning alerts.

The scan path is checked when inputs are read and again immediately before
scanner launch, after the asynchronous package install has completed. This
rejects a path that was safe at input validation but was swapped during
installation. Canonical containment uses exact real path component identity.
It does not fold case, so entries that differ only by case on a case-sensitive
Windows directory remain distinct; if exact ancestor identity cannot be
established, validation fails closed.

The action does not snapshot the checkout. A pathname cannot be made immune
to a write that happens after the final validation but before the scanner
opens every file, so the workspace must stay stable for the lifetime of the
step. Do not run another job, script or process that writes into the same
checkout concurrently. Use a fresh `actions/checkout` per job, or provide
external filesystem isolation or a snapshot when concurrent writers are in
scope.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The test suite covers input
validation, adversarial command-injection and path-traversal attempts, SARIF
2.1.0 output structure and a live integration scan of the published
`sentinel-lint` package; CI runs it on Ubuntu and Windows and then runs the
action itself against a fixture.

## License

[MIT](LICENSE)
