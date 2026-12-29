'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

const {
  ScanError,
  SCAN_EXIT,
  runScan,
  scanIsComplete,
  describeIncomplete,
} = require('../src/scan.cjs');

function reportWithIncomplete() {
  const reason = { code: 'file-limit', message: 'stopped after 1 files; 2 files were not read' };
  return {
    tool: { name: 'sentinel-lint', version: '0.15.0' },
    reportVersion: 1,
    summary: {
      filesScanned: 1,
      findings: 0,
      suppressed: 0,
      ruleErrors: 0,
      diagnostics: 1,
      complete: false,
      bySeverity: { info: 0, warning: 0, error: 0, critical: 0 },
    },
    findings: [],
    diagnostics: [reason],
    incomplete: [reason],
    rules: [],
  };
}

function makeScanner(t, exitCode, report, stderr = '') {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-scan-test-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const binPath = path.join(directory, 'fake-scanner.cjs');
  const source = [
    "'use strict';",
    "const fs = require('node:fs');",
    "const index = process.argv.indexOf('--output');",
    `fs.writeFileSync(process.argv[index + 1], ${JSON.stringify(JSON.stringify(report))});`,
    `process.stderr.write(${JSON.stringify(stderr)});`,
    `process.exit(${exitCode});`,
    '',
  ].join('\n');
  fs.writeFileSync(binPath, source, 'utf8');
  return { binPath, directory };
}

function scanWith(binPath, directory) {
  return runScan({
    binPath,
    scanPath: 'target',
    severity: 'warning',
    failOnFindings: true,
    jsonReportPath: path.join(directory, 'report.json'),
    cwd: directory,
  });
}

test('scanner exit code 4 is accepted and its report is returned', (t) => {
  const report = reportWithIncomplete();
  const { binPath, directory } = makeScanner(t, 4, report, 'scan incomplete\n');

  const scan = scanWith(binPath, directory);

  assert.equal(scan.exitCode, 4);
  assert.equal(scan.report.incomplete[0].code, 'file-limit');
  assert.equal(scan.report.summary.complete, false);
});

test('an unexpected scanner exit code is still rejected', (t) => {
  const { binPath, directory } = makeScanner(t, 5, reportWithIncomplete(), 'unexpected\n');

  assert.throws(() => scanWith(binPath, directory), ScanError);
});

test('scan completeness understands new reports and older reports', () => {
  const incomplete = reportWithIncomplete();
  assert.equal(scanIsComplete(incomplete, SCAN_EXIT.incomplete), false);
  assert.equal(scanIsComplete(incomplete, SCAN_EXIT.ok), false);

  const older = {
    reportVersion: 1,
    summary: { findings: 0, filesScanned: 1 },
    findings: [],
    diagnostics: [],
    rules: [],
  };
  assert.equal(scanIsComplete(older, SCAN_EXIT.ok), true);
});

test('incomplete scan descriptions name the reasons', () => {
  const report = reportWithIncomplete();
  const text = describeIncomplete(report.incomplete);
  assert.match(text, /scan incomplete: 1 part could not be checked/);
  assert.match(text, /file-limit: stopped after 1 files/);
  const ruled = describeIncomplete([
    { code: 'finding-limit', ruleId: 'container/mutable-copy-image', message: 'Dockerfile: only the first 100 findings are listed' },
  ]);
  assert.match(ruled, /finding-limit \(container\/mutable-copy-image\): Dockerfile/);
  assert.match(describeIncomplete([]), /did not name a reason/);

  const hostile = describeIncomplete([
    {
      code: 'finding-limit',
      message: 'k8s/::add-mask::\u202e\nthree.yaml ##[error] <img src=x> @everyone https://evil.example [ref][id]',
    },
  ]);
  assert.ok(hostile.startsWith('scan incomplete:'), 'the fixed prefix comes before repository text');
  assert.ok(hostile.includes('::add-mask::'));
  assert.equal(hostile.includes('\u202e'), false);
  assert.ok(hostile.includes('##[error]'));
  assert.ok(hostile.includes('<img src=x>'));
  assert.ok(hostile.includes('@everyone'));
  assert.ok(hostile.includes('//evil.example'));
  assert.ok(hostile.includes('[ref][id]'));
  assert.equal(hostile.includes('\n'), false);
});
