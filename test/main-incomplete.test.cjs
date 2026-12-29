'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

const { SCAN_EXIT } = require('../src/scan.cjs');

function reason() {
  return { code: 'file-limit', message: 'stopped after 1 files; 2 files were not read' };
}

function report({ findings = [], incomplete = [], complete = true } = {}) {
  return {
    tool: { name: 'sentinel-lint', version: '0.15.0' },
    reportVersion: 1,
    summary: {
      filesScanned: 1,
      findings: findings.length,
      suppressed: 0,
      ruleErrors: 0,
      diagnostics: incomplete.length,
      complete,
      bySeverity: {
        info: findings.filter((finding) => finding.severity === 'info').length,
        warning: findings.filter((finding) => finding.severity === 'warning').length,
        error: findings.filter((finding) => finding.severity === 'error').length,
        critical: findings.filter((finding) => finding.severity === 'critical').length,
      },
    },
    findings,
    diagnostics: incomplete,
    incomplete,
    rules: [
      {
        id: 'actions/missing-permissions',
        severity: 'warning',
        category: 'actions',
        cwe: 'CWE-272',
        owasp: ['A05:2021-Security Misconfiguration'],
        title: 'Workflow job has no explicit GITHUB_TOKEN permissions',
      },
    ],
  };
}

function warningFinding() {
  return {
    ruleId: 'actions/missing-permissions',
    severity: 'warning',
    category: 'actions',
    cwe: 'CWE-272',
    file: '.github/workflows/ci.yml',
    line: 1,
    column: 1,
    message: 'Workflow job has no explicit GITHUB_TOKEN permissions.',
    fix: 'Add a workflow level permissions block.',
    docsUrl: 'docs/rules.md#actionsmissing-permissions',
  };
}

function loadMainForScan(t, scanReport, exitCode) {
  const installModule = require('../src/install.cjs');
  const scanModule = require('../src/scan.cjs');
  const originalInstall = installModule.installSentinelLint;
  const originalRunScan = scanModule.runScan;

  installModule.installSentinelLint = async ({ installDir }) => {
    const packageRoot = path.join(installDir, 'package');
    fs.mkdirSync(path.join(packageRoot, 'bin'), { recursive: true });
    fs.writeFileSync(path.join(packageRoot, 'bin', 'sentinel-lint.mjs'), '// test double\n', 'utf8');
    return packageRoot;
  };
  scanModule.runScan = ({ jsonReportPath }) => {
    fs.writeFileSync(jsonReportPath, `${JSON.stringify(scanReport, null, 2)}\n`, 'utf8');
    return { exitCode, stderr: '', report: scanReport };
  };

  const mainPath = require.resolve('../src/main.cjs');
  delete require.cache[mainPath];
  const main = require('../src/main.cjs');
  t.after(() => {
    installModule.installSentinelLint = originalInstall;
    scanModule.runScan = originalRunScan;
    delete require.cache[mainPath];
  });
  return main;
}

function makeWorkspace(t) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-main-incomplete-'));
  fs.mkdirSync(path.join(workspace, 'target'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  return workspace;
}

function makeEnv(workspace, overrides = {}) {
  const outputFile = path.join(workspace, 'github-output.txt');
  return {
    env: {
      GITHUB_WORKSPACE: workspace,
      GITHUB_OUTPUT: outputFile,
      INPUT_VERSION: '0.15.0',
      INPUT_PATH: 'target',
      INPUT_SEVERITY: 'critical',
      INPUT_FORMAT: 'sarif',
      'INPUT_FAIL-ON-FINDINGS': 'true',
      ...overrides,
    },
    outputFile,
  };
}

function readOutputs(outputFile) {
  const outputs = new Map();
  for (const line of fs.readFileSync(outputFile, 'utf8').split('\n')) {
    if (line === '') continue;
    const eq = line.indexOf('=');
    outputs.set(line.slice(0, eq), line.slice(eq + 1));
  }
  return outputs;
}

async function runCaptured(main, env) {
  const chunks = [];
  const originalWrite = process.stdout.write;
  process.stdout.write = (chunk, encoding, callback) => {
    chunks.push(String(chunk));
    if (typeof encoding === 'function') encoding();
    else if (typeof callback === 'function') callback();
    return true;
  };
  try {
    return { code: await main.run(env), log: chunks.join('') };
  } finally {
    process.stdout.write = originalWrite;
  }
}

test('an incomplete scan fails after the report and outputs are written', async (t) => {
  const scanReport = report({ incomplete: [reason()], complete: false });
  const main = loadMainForScan(t, scanReport, SCAN_EXIT.incomplete);
  const workspace = makeWorkspace(t);
  const { env, outputFile } = makeEnv(workspace);

  const { code, log } = await runCaptured(main, env);

  assert.equal(code, 1);
  const outputs = readOutputs(outputFile);
  assert.equal(outputs.get('scan-complete'), 'false');
  const sarifFile = outputs.get('sarif-file');
  assert.ok(fs.existsSync(sarifFile));
  const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
  assert.match(log, /::error::sentinel-lint scan incomplete/);
  assert.match(log, /file-limit: stopped after 1 files/);
});

test('findings and incomplete coverage are both shown when findings win the scanner exit code', async (t) => {
  const scanReport = report({ findings: [warningFinding()], incomplete: [reason()], complete: false });
  const main = loadMainForScan(t, scanReport, SCAN_EXIT.findings);
  const workspace = makeWorkspace(t);
  const { env, outputFile } = makeEnv(workspace);

  const { code, log } = await runCaptured(main, env);

  assert.equal(code, 1);
  assert.match(log, /found findings at or above/);
  assert.match(log, /scan incomplete/);
  assert.match(log, /file-limit/);
  const outputs = readOutputs(outputFile);
  const sarif = JSON.parse(fs.readFileSync(outputs.get('sarif-file'), 'utf8'));
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
});

test('fail-on-findings false keeps an incomplete scan informational but not complete', async (t) => {
  const scanReport = report({ incomplete: [reason()], complete: false });
  const main = loadMainForScan(t, scanReport, SCAN_EXIT.ok);
  const workspace = makeWorkspace(t);
  const { env, outputFile } = makeEnv(workspace, { 'INPUT_FAIL-ON-FINDINGS': 'false' });

  const { code, log } = await runCaptured(main, env);

  assert.equal(code, 0);
  assert.equal(readOutputs(outputFile).get('scan-complete'), 'false');
  assert.match(log, /::notice::sentinel-lint scan incomplete/);
  assert.equal(log.includes('::error::'), false);
});

for (const complete of [true, false]) {
  test(`informational scan preserves warning findings in the notice (complete=${complete})`, async (t) => {
    const scanReport = report({ findings: [warningFinding()], complete, incomplete: complete ? [] : [reason()] });
    const main = loadMainForScan(t, scanReport, SCAN_EXIT.ok);
    const { env } = makeEnv(makeWorkspace(t), { INPUT_SEVERITY: 'warning', 'INPUT_FAIL-ON-FINDINGS': 'false' });
    const { code, log } = await runCaptured(main, env);

    assert.equal(code, 0);
    assert.doesNotMatch(log, /none at or above/);
    assert.match(log, /::notice::.*1 finding.*fail-on-findings is false/);
  });
}

async function runAndCapture(t, scanReport, exitCode, extra = {}) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-main-log-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const main = loadMainForScan(t, scanReport, exitCode);
  const write = process.stdout.write;
  let log = '';
  process.stdout.write = (chunk) => {
    log += chunk;
    return true;
  };
  try {
    const code = await main.run({ GITHUB_WORKSPACE: workspace, GITHUB_OUTPUT: path.join(workspace, 'output'), ...extra });
    return { code, log };
  } finally {
    process.stdout.write = write;
  }
}

test('a red step names the findings in the log, whatever the report format is', async (t) => {
  const hostile = { ...warningFinding(), message: '::error::made up ##[error]made up' };
  const { code, log } = await runAndCapture(t, report({ findings: [warningFinding(), hostile] }), SCAN_EXIT.findings);
  assert.equal(code, 1);
  assert.match(log, /^warning {2}actions\/missing-permissions {2}\.github\/workflows\/ci\.yml:1:1$/m);
  assert.match(log, /^ {2}fix: Add a workflow level permissions block\.$/m);
  // Text of the scanned repository stands where the runner reads no commands.
  const [, token] = /^::stop-commands::(\S{20,})$/m.exec(log);
  const quiet = log.slice(log.indexOf(token) + token.length, log.indexOf(`::${token}::`));
  assert.ok(quiet.includes('::error::made up'));
  assert.ok(!log.includes('##[error]'));
});

test('a very long report has one line for each finding in the log, the worst first', async (t) => {
  const many = (length) => Array.from({ length }, (_, index) => ({ ...warningFinding(), line: index + 1 }));
  const error = { ...warningFinding(), severity: 'error', line: 999 };
  const places = (log) => log.match(/^(?:warning|error) {2}actions\/missing-permissions {2}\.github\/workflows\/ci\.yml:\d+:1$/gm);

  const all = await runAndCapture(t, report({ findings: [...many(120), error] }), SCAN_EXIT.findings);
  assert.equal(places(all.log).length, 121);
  assert.match(places(all.log)[0], /^error .*:999:1$/);
  assert.match(all.log, /::error::.*the log above lists them$/m);

  const { log } = await runAndCapture(t, report({ findings: [...many(230), error] }), SCAN_EXIT.findings);
  assert.equal(places(log).length, 200);
  assert.match(places(log)[0], /^error .*:999:1$/);
  assert.match(log, /^31 more in sentinel-lint\.sarif$/m);
  assert.match(log, /231 {2}actions\/missing-permissions|230 more as warning/);
  assert.match(log, /::error::.*the log above lists the worst 200 of them, and sentinel-lint\.sarif has all$/m);
});

test('a scan without findings adds no list to the log', async (t) => {
  const { code, log } = await runAndCapture(t, report(), 0);
  assert.equal(code, 0);
  assert.doesNotMatch(log, /stop-commands/);
});
