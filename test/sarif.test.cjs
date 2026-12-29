'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  ReportError,
  artifactUri,
  fingerprintFor,
  jsonReportToSarif,
  serializeSarif,
} = require('../src/sarif.cjs');

/**
 * A representative scan report in the exact reportVersion 1 shape produced
 * by the published sentinel-lint 0.15.0 scanner.
 */
function sampleReport() {
  return {
    tool: { name: 'sentinel-lint', version: '0.15.0' },
    reportVersion: 1,
    summary: {
      filesScanned: 1,
      findings: 2,
      suppressed: 0,
      ruleErrors: 0,
      diagnostics: 0,
      complete: true,
      bySeverity: { info: 0, warning: 1, error: 1, critical: 0 },
    },
    findings: [
      {
        ruleId: 'repo/missing-security-policy',
        severity: 'warning',
        category: 'repo',
        cwe: null,
        file: null,
        line: 1,
        column: 1,
        message: 'No SECURITY.md was found at the repository root.',
        fix: 'Add SECURITY.md with a private reporting channel.',
        docsUrl: 'docs/rules.md#repomissing-security-policy',
      },
      {
        ruleId: 'repo/child-process-injection',
        severity: 'error',
        category: 'repo',
        cwe: 'CWE-78',
        file: 'evil.mjs',
        line: 3,
        column: 10,
        message: 'child_process.exec receives a command assembled from interpolated data.',
        related: [
          {
            file: 'evil.mjs',
            line: 1,
            column: 10,
            endLine: 1,
            endColumn: 28,
            message: 'interpolated data enters the command here',
            kind: 'source',
          },
        ],
        fix: 'Use execFile or spawn with an argument array.',
        docsUrl: 'docs/rules.md#repochild-process-injection',
      },
    ],
    diagnostics: [],
    incomplete: [],
    rules: [
      {
        id: 'repo/missing-security-policy',
        severity: 'warning',
        category: 'repo',
        cwe: null,
        owasp: [],
        title: 'repository has no security policy',
      },
      {
        id: 'repo/child-process-injection',
        severity: 'error',
        category: 'repo',
        cwe: 'CWE-78',
        owasp: ['A03:2021-Injection'],
        title: 'child process command injection',
      },
    ],
  };
}

test('the conversion produces a valid SARIF 2.1.0 envelope', () => {
  const sarif = jsonReportToSarif(sampleReport());
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.ok(Array.isArray(sarif.runs));
  assert.equal(sarif.runs.length, 1);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, 'sentinel-lint');
  assert.equal(run.tool.driver.version, '0.15.0');
  assert.equal(run.tool.driver.informationUri, 'https://github.com/draarivpatel-ui/sentinel-lint');
  assert.ok(Array.isArray(run.tool.driver.rules));
  assert.ok(Array.isArray(run.results));
});

test('every rule carries the SARIF 2.1.0 reporting descriptor shape', () => {
  const sarif = jsonReportToSarif(sampleReport());
  for (const rule of sarif.runs[0].tool.driver.rules) {
    assert.equal(typeof rule.id, 'string');
    assert.equal(typeof rule.name, 'string');
    assert.ok(/^[A-Za-z0-9_]+$/.test(rule.name), 'rule name must be a valid SARIF logical name');
    assert.equal(typeof rule.shortDescription.text, 'string');
    assert.ok(['note', 'warning', 'error'].includes(rule.defaultConfiguration.level));
    assert.ok(Array.isArray(rule.properties.tags));
    assert.ok(rule.properties.tags.includes('security'));
  }
});

test('every result carries the SARIF 2.1.0 result shape with a valid location', () => {
  const sarif = jsonReportToSarif(sampleReport());
  assert.equal(sarif.runs[0].results.length, 2);
  for (const result of sarif.runs[0].results) {
    assert.equal(typeof result.ruleId, 'string');
    assert.ok(['note', 'warning', 'error'].includes(result.level));
    assert.equal(typeof result.message.text, 'string');
    assert.ok(Array.isArray(result.locations));
    const physical = result.locations[0].physicalLocation;
    assert.equal(typeof physical.artifactLocation.uri, 'string');
    assert.ok(!physical.artifactLocation.uri.startsWith('/'), 'artifact URI must be relative');
    assert.ok(Number.isInteger(physical.region.startLine) && physical.region.startLine >= 1);
    assert.ok(Number.isInteger(physical.region.startColumn) && physical.region.startColumn >= 1);
    assert.equal(typeof result.partialFingerprints['sentinelLintFindingHash/v1'], 'string');
  }
});

test('severity levels map exactly like the upstream scanner reporter', () => {
  const report = sampleReport();
  const sarif = jsonReportToSarif(report);
  const byRule = new Map(sarif.runs[0].results.map((r) => [r.ruleId, r.level]));
  assert.equal(byRule.get('repo/missing-security-policy'), 'warning');
  assert.equal(byRule.get('repo/child-process-injection'), 'error');
});

test('finding notes join the SARIF message with only the two link guards and no control characters', () => {
  const report = sampleReport();
  const note =
    'Only project text writes docs/x.md [x](https://evil.example) <https://evil.example> ' +
    '<img src=x> @everyone www.evil.example [ref][id] ::add-mask:: \u001b\u202e';
  report.findings[1].note = note;

  const sarif = jsonReportToSarif(report);
  const result = sarif.runs[0].results.find((entry) => entry.ruleId === 'repo/child-process-injection');
  assert.ok(result.message.text.includes('Only project text writes docs/x.md'));
  assert.ok(!result.message.text.includes('](https://evil.example)'));
  assert.ok(!result.message.text.includes('<https://evil.example'));
  assert.ok(result.message.text.includes('] (https://evil.example)'));
  assert.ok(result.message.text.includes('< https://evil.example'));
  assert.ok(result.message.text.includes('//evil.example'));
  assert.ok(result.message.text.includes('www.evil.example'));
  assert.ok(result.message.text.includes('<img src=x>'));
  assert.ok(result.message.text.includes('@everyone'));
  assert.ok(result.message.text.includes('[ref][id]'));
  assert.ok(result.message.text.includes('::add-mask::'));
  assert.ok(!result.message.text.includes(': :add-mask: :'));
  assert.ok(!/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/.test(result.message.text));

  const withoutNote = { ...report.findings[1] };
  delete withoutNote.note;
  assert.equal(fingerprintFor(report.findings[1]), fingerprintFor(withoutNote), 'a note must not change alert identity');
});

test('ruleIndex points at the matching driver rule', () => {
  const sarif = jsonReportToSarif(sampleReport());
  const rules = sarif.runs[0].tool.driver.rules;
  assert.deepEqual(rules.map((rule) => rule.id), ['repo/child-process-injection', 'repo/missing-security-policy']);
  for (const result of sarif.runs[0].results) {
    assert.equal(rules[result.ruleIndex].id, result.ruleId);
  }
});

test('repo level findings without a file still produce a valid location', () => {
  const sarif = jsonReportToSarif(sampleReport());
  const repoFinding = sarif.runs[0].results.find((r) => r.ruleId === 'repo/missing-security-policy');
  const uri = repoFinding.locations[0].physicalLocation.artifactLocation.uri;
  assert.equal(uri, '.sentinelrc.json');
  assert.ok(!uri.startsWith('/'));
});

test('hostile paths cannot escape into absolute artifact URIs', () => {
  assert.equal(artifactUri('../../etc/passwd'), 'etc/passwd');
  assert.equal(artifactUri('/etc/passwd'), 'etc/passwd');
  assert.equal(artifactUri('C:\\Windows\\system32'), 'Windows/system32');
  assert.equal(artifactUri('src/some file.mjs'), 'src/some%20file.mjs');
  assert.ok(!artifactUri('..').startsWith('/'));
  assert.equal(artifactUri('..'), '.sentinelrc.json');
});

test('fingerprints are stable and independent of the line number', () => {
  const finding = sampleReport().findings[1];
  const moved = { ...finding, line: 99, column: 1 };
  assert.equal(fingerprintFor(finding), fingerprintFor(moved));
  const other = { ...finding, message: 'different message' };
  assert.notEqual(fingerprintFor(finding), fingerprintFor(other));
});

test('mcp invalid-config fingerprints ignore the position inside the message', () => {
  const base = {
    ruleId: 'mcp/invalid-config',
    file: 'mcp-config.json',
    message: 'MCP configuration is nested too deep to check: maximum nesting depth exceeded at line 1, column 538.',
  };
  const moved = {
    ...base,
    message: 'MCP configuration is nested too deep to check: maximum nesting depth exceeded at line 4, column 12.',
  };
  assert.equal(fingerprintFor(base), fingerprintFor(moved));
  const different = { ...base, message: 'MCP configuration is not valid JSON: unexpected end of input.' };
  assert.notEqual(fingerprintFor(base), fingerprintFor(different));
});

test('serialization round trips as parseable JSON with a trailing newline', () => {
  const text = serializeSarif(jsonReportToSarif(sampleReport()));
  assert.ok(text.endsWith('\n'));
  const parsed = JSON.parse(text);
  assert.equal(parsed.version, '2.1.0');
});

test('related evidence becomes SARIF relatedLocations', () => {
  const sarif = jsonReportToSarif(sampleReport());
  const result = sarif.runs[0].results.find((entry) => entry.ruleId === 'repo/child-process-injection');
  assert.ok(Array.isArray(result.relatedLocations));
  assert.equal(result.relatedLocations.length, 1);
  const related = result.relatedLocations[0];
  assert.equal(related.id, 1);
  assert.equal(related.physicalLocation.artifactLocation.uri, 'evil.mjs');
  assert.equal(related.physicalLocation.region.startLine, 1);
  assert.equal(related.physicalLocation.region.endColumn, 28);
  assert.equal(related.message.text, 'interpolated data enters the command here');
  assert.equal(related.properties.kind, 'source');
});

test('rule metadata carries help links, severity, CWE and OWASP tags', () => {
  const sarif = jsonReportToSarif(sampleReport());
  const rule = sarif.runs[0].tool.driver.rules.find((entry) => entry.id === 'repo/child-process-injection');
  assert.equal(rule.defaultConfiguration.level, 'error');
  assert.equal(rule.helpUri, 'https://github.com/draarivpatel-ui/sentinel-lint/blob/main/docs/rules.md#repochild-process-injection');
  assert.equal(rule.properties.cwe, 'CWE-78');
  assert.equal(rule.help.text, 'Remediation: Use execFile or spawn with an argument array.');
  assert.equal(rule.properties['security-severity'], '7.0');
  assert.ok(rule.properties.tags.includes('cwe-78'));
  assert.ok(rule.properties.tags.includes('owasp-a03-2021-injection'));
  assert.deepEqual(rule.properties.owasp, ['A03:2021-Injection']);
});

test('new rule categories pass through to rule tags and result properties', () => {
  const report = sampleReport();
  report.rules[1].category = 'supply-chain';
  report.findings[1].category = 'supply-chain';
  const sarif = jsonReportToSarif(report);
  const rule = sarif.runs[0].tool.driver.rules.find((entry) => entry.id === 'repo/child-process-injection');
  const result = sarif.runs[0].results.find((entry) => entry.ruleId === 'repo/child-process-injection');
  assert.ok(rule.properties.tags.includes('supply-chain'));
  assert.equal(result.properties.category, 'supply-chain');
});

test('incomplete scans set executionSuccessful false and diagnostics become notifications', () => {
  const report = sampleReport();
  const reason = { code: 'file-limit', message: 'stopped after 1 files; 2 files were not read' };
  report.summary.complete = false;
  report.summary.diagnostics = 2;
  report.incomplete = [reason];
  report.diagnostics = [reason, { code: 'yaml-syntax', ruleId: 'k8s/privileged-container', message: 'the rest was still read' }];

  const sarif = jsonReportToSarif(report);
  const invocation = sarif.runs[0].invocations[0];
  assert.equal(invocation.executionSuccessful, false);
  assert.equal(invocation.properties.complete, false);
  const incompleteNotification = invocation.toolExecutionNotifications.find((entry) => entry.descriptor.id === 'file-limit');
  assert.equal(incompleteNotification.level, 'error');
  assert.match(incompleteNotification.message.text, /stopped after 1 files/);
  const diagnostic = invocation.toolExecutionNotifications.find((entry) => entry.descriptor.id === 'yaml-syntax');
  assert.equal(diagnostic.level, 'warning');
  assert.equal(diagnostic.properties.ruleId, 'k8s/privileged-container');
});

test('an incomplete reason missing from capped diagnostics still becomes an error notification', () => {
  const report = sampleReport();
  const reason = {
    code: 'finding-scan-limit',
    message: 'the report holds 300000 findings; 20 more were left out, those with the lowest severity first',
  };
  report.summary.complete = false;
  report.incomplete = [reason];
  report.diagnostics = [{ code: 'yaml-syntax', ruleId: 'k8s/privileged-container', message: 'the rest was still read' }];

  const sarif = jsonReportToSarif(report);
  const notifications = sarif.runs[0].invocations[0].toolExecutionNotifications;
  const incompleteNotification = notifications.find((entry) => entry.descriptor.id === 'finding-scan-limit');
  assert.ok(incompleteNotification, 'the incomplete reason must reach SARIF even when ordinary diagnostics are capped');
  assert.equal(incompleteNotification.level, 'error');
  assert.match(incompleteNotification.message.text, /300000 findings/);
});

test('a complete scan sets executionSuccessful true', () => {
  const sarif = jsonReportToSarif(sampleReport());
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(sarif.runs[0].invocations[0].properties.complete, true);
});

test('a scanner 0.2.0 report without the new fields still converts', () => {
  const report = sampleReport();
  report.tool.version = '0.2.0';
  delete report.summary.complete;
  delete report.incomplete;
  for (const finding of report.findings) delete finding.related;
  for (const rule of report.rules) delete rule.owasp;

  const sarif = jsonReportToSarif(report);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(sarif.runs[0].invocations[0].properties.complete, true);
  for (const result of sarif.runs[0].results) assert.equal(result.relatedLocations, undefined);
});

test('unsupported or malformed reports are rejected', () => {
  assert.throws(() => jsonReportToSarif(null), ReportError);
  assert.throws(() => jsonReportToSarif({ reportVersion: 2, findings: [], rules: [] }), ReportError);
  assert.throws(() => jsonReportToSarif({ reportVersion: 1 }), ReportError);
});

test('conversion is deterministic for the same report', () => {
  const first = serializeSarif(jsonReportToSarif(sampleReport()));
  const second = serializeSarif(jsonReportToSarif(sampleReport()));
  assert.equal(first, second);
});
