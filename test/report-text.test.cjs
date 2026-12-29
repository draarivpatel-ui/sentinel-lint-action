'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { renderTextReport, readExplainableRules } = require('../src/report-text.cjs');

function reportWith(findings) {
  return {
    tool: { name: 'sentinel-lint', version: '0.15.0' },
    reportVersion: 1,
    summary: {
      filesScanned: 3,
      findings: findings.length,
      suppressed: 0,
      ruleErrors: 0,
      diagnostics: 0,
      bySeverity: {
        info: findings.filter((f) => f.severity === 'info').length,
        warning: findings.filter((f) => f.severity === 'warning').length,
        error: findings.filter((f) => f.severity === 'error').length,
        critical: findings.filter((f) => f.severity === 'critical').length,
      },
    },
    findings,
    diagnostics: [],
    rules: [],
  };
}

test('an empty report renders a clean summary', () => {
  const text = renderTextReport(reportWith([]));
  assert.ok(text.includes('0 findings in 3 files'));
  assert.ok(text.includes('no findings'));
  assert.ok(text.endsWith('\n'));
});

test('findings render with severity, rule, location, message and fix', () => {
  const text = renderTextReport(
    reportWith([
      {
        ruleId: 'repo/child-process-injection',
        severity: 'error',
        category: 'repo',
        cwe: 'CWE-78',
        file: 'evil.mjs',
        line: 3,
        column: 10,
        message: 'injection risk',
        related: [
          {
            file: 'evil.mjs',
            line: 1,
            column: 8,
            message: 'user input enters here',
            kind: 'source',
          },
        ],
        fix: 'use execFile',
        docsUrl: null,
      },
    ]),
  );
  assert.ok(text.includes('1 finding in 3 files'));
  assert.ok(text.includes('error  repo/child-process-injection  evil.mjs:3:10'));
  assert.ok(text.includes('injection risk'));
  assert.ok(text.includes('fix: use execFile'));
  assert.ok(text.includes('related [source]: evil.mjs:1:8  user input enters here'));
  assert.ok(text.includes('1 error'));
  assert.ok(!text.includes('Findings by rule:'), 'short reports do not need the long-report overview');
});

test('repo level findings render without a file location', () => {
  const text = renderTextReport(
    reportWith([
      {
        ruleId: 'repo/missing-security-policy',
        severity: 'warning',
        category: 'repo',
        cwe: null,
        file: null,
        line: 1,
        column: 1,
        message: 'no policy',
        fix: null,
        docsUrl: null,
      },
    ]),
  );
  assert.ok(text.includes('repo/missing-security-policy  repository'));
});

test('finding notes render as one cleaned line below the message', () => {
  const text = renderTextReport(
    reportWith([
      {
        ruleId: 'actions/script-injection',
        severity: 'warning',
        category: 'actions',
        cwe: 'CWE-94',
        file: '.github/workflows/ci.yml',
        line: 8,
        column: 15,
        message: 'input reaches a shell',
        note: 'Only someone with write access sets this input.\nSecond line ##[error] \u202e',
        fix: null,
        docsUrl: null,
      },
    ]),
  );
  assert.ok(text.includes('note: Only someone with write access sets this input. Second line ##[error]'));
  assert.ok(!text.includes('## [error]'));
  assert.ok(!text.includes('\u202e'));
  assert.equal(text.includes('note: Only someone with write access sets this input.\nSecond'), false);
});

test('long reports end with urgent places, rule counts, unpinned actions and a next command', () => {
  const findings = [];
  for (const line of [1, 2]) {
    findings.push({
      ruleId: 'repo/z-urgent',
      severity: 'critical',
      category: 'repo',
      cwe: null,
      file: 'z.mjs',
      line,
      column: 1,
      message: 'critical problem',
      fix: null,
      docsUrl: null,
    });
  }
  for (let index = 0; index < 14; index += 1) {
    findings.push({
      ruleId: 'repo/generic-warning',
      severity: 'warning',
      category: 'repo',
      cwe: null,
      file: `w${index}.mjs`,
      line: 1,
      column: 1,
      message: 'warning problem',
      fix: null,
      docsUrl: null,
    });
  }
  for (const spec of ['octocat/tool-a@v1', 'otherowner/tool-b@v2', 'octocat/hello-world/tools/x@main']) {
    findings.push({
      ruleId: 'actions/unpinned-action',
      severity: 'warning',
      category: 'actions',
      cwe: null,
      file: '.github/workflows/ci.yml',
      line: findings.length + 1,
      column: 1,
      message: `Third-party action "${spec}" uses ref "main" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.`,
      fix: null,
      docsUrl: null,
    });
  }

  const explainableRules = new Set(['repo/z-urgent', 'actions/unpinned-action']);
  const text = renderTextReport(reportWith(findings), { repository: 'octocat/hello-world', explainableRules });
  assert.ok(text.includes('Fix these first:'));
  assert.match(text, /CRITICAL\s+z\.mjs:1:1\s+repo\/z-urgent, 1 more in this file/);
  assert.ok(text.includes('Findings by rule:'));
  assert.match(text, /CRITICAL\s+2\s+repo\/z-urgent/);
  assert.match(text, /WARNING\s+3\s+actions\/unpinned-action, by action:/);
  const overview = text.slice(text.indexOf('Findings by rule:'));
  assert.ok(!overview.includes('octocat/tool-a@v1'), 'an action of the repository owner is not a third-party row');
  assert.ok(overview.includes('otherowner/tool-b@v2'));
  assert.ok(overview.includes('2 places with actions of the owner of this repository'));
  assert.ok(
    text.trimEnd().endsWith('npx sentinel-lint@0.15.0 explain repo/z-urgent'),
    'the overview must end the report with a next command that does not need a prior install',
  );

  const oldReport = reportWith(findings);
  oldReport.tool.version = '0.12.2';
  const oldText = renderTextReport(oldReport, { repository: 'octocat/hello-world', explainableRules });
  assert.ok(!oldText.includes('explain repo/z-urgent'), 'scanner versions before explain must not suggest it');
  assert.ok(!oldText.includes('Next, read what the first rule means'), 'the command lead-in goes out with the command');

  const explicitOld = renderTextReport(reportWith(findings), {
    repository: 'octocat/hello-world',
    scannerVersion: '0.12.2',
    explainableRules,
  });
  assert.ok(!explicitOld.includes('explain repo/z-urgent'), 'the chosen scanner version overrides report metadata');
});

test('the overview never suggests explain for plugin or unknown rules', () => {
  const pluginOnly = [];
  for (let index = 0; index < 18; index += 1) {
    pluginOnly.push({
      ruleId: 'plugin/invented-rule',
      severity: 'critical',
      category: 'plugin',
      cwe: null,
      file: `p${index}.mjs`,
      line: 1,
      column: 1,
      message: 'plugin problem',
      fix: null,
      docsUrl: null,
    });
  }
  const unknownText = renderTextReport(reportWith(pluginOnly), {
    scannerVersion: '0.15.0',
    explainableRules: new Set(['actions/unpinned-action']),
  });
  assert.ok(!unknownText.includes('explain plugin/invented-rule'));
  assert.ok(!unknownText.includes('Next, read what the first rule means'));

  const mixed = pluginOnly.concat([
    {
      ruleId: 'actions/unpinned-action',
      severity: 'warning',
      category: 'actions',
      cwe: null,
      file: '.github/workflows/ci.yml',
      line: 4,
      column: 1,
      message: 'Third-party action "octocat/tool-a@v1" uses ref "main" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.',
      fix: null,
      docsUrl: null,
    },
  ]);
  const mixedText = renderTextReport(reportWith(mixed), {
    scannerVersion: '0.15.0',
    explainableRules: new Set(['actions/unpinned-action']),
  });
  assert.ok(mixedText.includes('npx sentinel-lint@0.15.0 explain actions/unpinned-action'));
  assert.ok(!mixedText.includes('explain plugin/invented-rule'));
});

test('hostile action text stays copyable in the overview with control characters removed', () => {
  const hostileA = 'octocat/::add-mask:: ::set-output <img src=x> @everyone https://evil.example [ref][id]\u202e';
  const hostileB = 'octocat/second::add-mask:: <b>@everyone www.evil.example [x][y]';
  const findings = [];
  for (let index = 0; index < 18; index += 1) {
    const action = index % 2 === 0 ? hostileA : hostileB;
    findings.push({
      ruleId: 'actions/unpinned-action',
      severity: 'warning',
      category: 'actions',
      cwe: null,
      file: '.github/workflows/ci.yml',
      line: index + 1,
      column: 1,
      message: `Third-party action "${action}" uses ref "main" but is not commit-pinned in the workflow or lockfile; pin it to a full 40 character commit SHA.`,
      fix: null,
      docsUrl: null,
    });
  }

  const text = renderTextReport(reportWith(findings));
  assert.ok(text.includes('::add-mask::'));
  assert.ok(text.includes('::set-output'));
  assert.ok(text.includes('<img src=x>'));
  assert.ok(text.includes('<b>@everyone'));
  assert.ok(text.includes('@everyone'));
  assert.ok(text.includes('//evil.example'));
  assert.ok(text.includes('www.evil.example'));
  assert.ok(text.includes('[ref][id]'));
  assert.ok(text.includes('[x][y]'));
  assert.ok(!text.includes('\u202e'));
  assert.ok(!text.includes(': :add-mask: :'));
  assert.ok(!text.includes('< img'));
  assert.ok(!text.includes('@ everyone'));
});

test('readExplainableRules reads rule headings from the installed package documentation', (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-rules-doc-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'docs'), { recursive: true });
  fs.writeFileSync(
    path.join(root, 'docs', 'rules.md'),
    '# Rules\n\n## actions/script-injection\ntext\n## repo/child-process-injection\ntext\n## not a rule\n',
    'utf8',
  );
  assert.deepEqual(
    [...readExplainableRules(root)].sort(),
    ['actions/script-injection', 'repo/child-process-injection'],
  );
  assert.equal(readExplainableRules(path.join(root, 'missing')).size, 0);
});

test('incomplete reasons and diagnostics render without duplicating the incomplete reason', () => {
  const report = reportWith([]);
  const reason = { code: 'finding-limit', ruleId: 'container/mutable-copy-image', message: 'Dockerfile: only the first 100 findings of a rule are listed for this file' };
  report.summary.complete = false;
  report.incomplete = [reason];
  report.diagnostics = [reason, { code: 'yaml-syntax', ruleId: 'k8s/privileged-container', message: 'the rest was still read' }];

  const text = renderTextReport(report);

  assert.ok(text.includes('incomplete scan: 1 part could not be checked'));
  assert.ok(text.includes('finding-limit (container/mutable-copy-image): Dockerfile: only the first 100 findings'));
  assert.ok(text.includes('diagnostics: 1'));
  assert.ok(text.includes('yaml-syntax (k8s/privileged-container): the rest was still read'));
  assert.equal(text.match(/finding-limit \(container\/mutable-copy-image\): Dockerfile/g).length, 1);
});

test('rendering is deterministic and ordered by severity', () => {
  const report = reportWith([
    { ruleId: 'a/info-rule', severity: 'info', category: 'repo', cwe: null, file: 'a.mjs', line: 1, column: 1, message: 'info one', fix: null, docsUrl: null },
    { ruleId: 'b/critical-rule', severity: 'critical', category: 'repo', cwe: null, file: 'b.mjs', line: 1, column: 1, message: 'critical one', fix: null, docsUrl: null },
  ]);
  const first = renderTextReport(report);
  const second = renderTextReport(report);
  assert.equal(first, second);
  assert.ok(first.indexOf('critical one') < first.indexOf('info one'));
});
