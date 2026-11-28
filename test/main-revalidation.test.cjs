'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');

test('the scan path is revalidated after install before the scanner launches', async (t) => {
  const parent = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-main-revalidation-'));
  const workspace = path.join(parent, 'workspace');
  const scanTarget = path.join(workspace, 'target');
  const outside = path.join(parent, 'outside');
  fs.mkdirSync(scanTarget, { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, 'secret.txt'), 'outside the workspace');

  const installModule = require('../src/install.cjs');
  const scanModule = require('../src/scan.cjs');
  const originalInstall = installModule.installSentinelLint;
  const originalRunScan = scanModule.runScan;
  let scanCalls = 0;

  installModule.installSentinelLint = async ({ installDir }) => {
    fs.rmSync(scanTarget, { recursive: true, force: true });
    fs.symlinkSync(outside, scanTarget, process.platform === 'win32' ? 'junction' : 'dir');
    const packageRoot = path.join(installDir, 'package');
    fs.mkdirSync(path.join(packageRoot, 'bin'), { recursive: true });
    fs.writeFileSync(path.join(packageRoot, 'bin', 'sentinel-lint.mjs'), '// test double\n');
    return packageRoot;
  };
  scanModule.runScan = ({ jsonReportPath }) => {
    scanCalls += 1;
    const report = { reportVersion: 1, summary: { findings: 0, filesScanned: 0 }, findings: [] };
    fs.writeFileSync(jsonReportPath, JSON.stringify(report));
    return { exitCode: 0, stderr: '', report };
  };
  t.after(() => {
    installModule.installSentinelLint = originalInstall;
    scanModule.runScan = originalRunScan;
    fs.rmSync(parent, { recursive: true, force: true });
  });

  const { run } = require('../src/main.cjs');
  const outputFile = path.join(workspace, 'github-output.txt');
  const code = await run({
    GITHUB_WORKSPACE: workspace,
    GITHUB_OUTPUT: outputFile,
    INPUT_VERSION: '9.9.9',
    INPUT_PATH: 'target',
    INPUT_SEVERITY: 'warning',
    INPUT_FORMAT: 'json',
    'INPUT_FAIL-ON-FINDINGS': 'false',
  });

  assert.equal(code, 1);
  assert.equal(scanCalls, 0);
});
