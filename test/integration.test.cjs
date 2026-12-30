'use strict';

/**
 * Live integration tests against the published sentinel-lint npm package.
 * These tests need network access to the npm registry. Set
 * SENTINEL_ACTION_SKIP_NETWORK=1 to skip them in offline environments.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');

const { run } = require('../src/main.cjs');
const { installSentinelLint } = require('../src/install.cjs');
const { jsonReportToSarif, messageText } = require('../src/sarif.cjs');
const { SUMMARY_SOFT_CAP } = require('../src/t3-summary.cjs');

const SKIP = process.env.SENTINEL_ACTION_SKIP_NETWORK === '1';
const VULNERABLE_FIXTURE = path.join(__dirname, 'fixtures', 'vulnerable');
const INCOMPLETE_FIXTURE = path.join(__dirname, 'fixtures', 'incomplete');
const RELATED_FIXTURE = path.join(__dirname, 'fixtures', 'related');
const PROJECT_INPUT_FIXTURE = path.join(__dirname, 'fixtures', 'project-input');

function makeWorkspace(fixture = VULNERABLE_FIXTURE) {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-it-workspace-'));
  const target = path.join(workspace, 'target');
  fs.cpSync(fixture, target, { recursive: true });
  return workspace;
}

function makeEnv(workspace, overrides) {
  const outputFile = path.join(workspace, 'github-output.txt');
  return {
    env: {
      GITHUB_WORKSPACE: workspace,
      GITHUB_OUTPUT: outputFile,
      INPUT_PATH: 'target',
      INPUT_SEVERITY: 'warning',
      INPUT_FORMAT: 'sarif',
      'INPUT_FAIL-ON-FINDINGS': 'false',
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

test('the exact published package installs into an isolated prefix', { skip: SKIP }, async () => {
  const installDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-it-install-'));
  try {
    const root = await installSentinelLint({ version: '0.21.0', installDir });
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    assert.equal(manifest.name, 'sentinel-lint');
    assert.equal(manifest.version, '0.21.0');
    assert.ok(fs.existsSync(path.join(root, 'bin', 'sentinel-lint.mjs')));
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test('full action run with format sarif produces valid SARIF 2.1.0 and correct outputs', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, { INPUT_FORMAT: 'sarif', 'INPUT_FAIL-ON-FINDINGS': 'false' });

  const code = await run(env);
  assert.equal(code, 0);

  const outputs = readOutputs(outputFile);
  const count = Number(outputs.get('findings-count'));
  assert.ok(Number.isInteger(count) && count >= 1, 'the vulnerable fixture must produce findings');
  assert.equal(outputs.get('scan-complete'), 'true');

  const sarifFile = outputs.get('sarif-file');
  assert.ok(sarifFile.length > 0);
  assert.equal(outputs.get('report-file'), sarifFile);
  assert.ok(fs.existsSync(sarifFile));

  const sarif = JSON.parse(fs.readFileSync(sarifFile, 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'sentinel-lint');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 101);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(sarif.runs[0].results.length, count);
  const ruleIds = new Set(sarif.runs[0].results.map((entry) => entry.ruleId));
  for (const ruleId of [
    'actions/unpinned-docker-action',
    'container/compose-mutable-image',
    'container/mutable-copy-image',
    'repo/python-jinja-autoescape-false',
    'repo/python-insecure-yaml-load',
    'terraform/elasticache-at-rest-encryption-disabled',
    'terraform/memorydb-tls-disabled',
    'terraform/lb-listener-http',
  ]) {
    assert.ok(ruleIds.has(ruleId), `the 0.21.0 fixture must produce ${ruleId}`);
  }
  for (const result of sarif.runs[0].results) {
    assert.equal(typeof result.ruleId, 'string');
    assert.ok(Array.isArray(result.locations));
    const uri = result.locations[0].physicalLocation.artifactLocation.uri;
    assert.ok(!uri.startsWith('/'), 'artifact URIs must be repository relative');
  }
});

test('full action run with format json fails the step when findings reach the threshold', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, { INPUT_FORMAT: 'json', 'INPUT_FAIL-ON-FINDINGS': 'true', INPUT_SEVERITY: 'warning' });

  const code = await run(env);
  assert.equal(code, 1, 'warning level findings exist in the fixture, so the step must fail');

  const outputs = readOutputs(outputFile);
  const count = Number(outputs.get('findings-count'));
  assert.ok(count >= 1);
  assert.equal(outputs.get('sarif-file'), '');
  const report = JSON.parse(fs.readFileSync(outputs.get('report-file'), 'utf8'));
  assert.equal(report.reportVersion, 1);
  assert.equal(report.summary.findings, count);
});

test('full action run with format text writes a readable report', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, { INPUT_FORMAT: 'text', 'INPUT_FAIL-ON-FINDINGS': 'false' });

  const code = await run(env);
  assert.equal(code, 0);
  const outputs = readOutputs(outputFile);
  const text = fs.readFileSync(outputs.get('report-file'), 'utf8');
  assert.ok(text.includes('scan report'));
  assert.ok(/finding|findings/.test(text));
});

test('project-only inputs are warnings with notes and severity error stays green', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace(PROJECT_INPUT_FIXTURE);
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const summaryFile = path.join(workspace, 'github-summary.md');
  const { env, outputFile } = makeEnv(workspace, {
    INPUT_FORMAT: 'sarif',
    INPUT_SEVERITY: 'error',
    'INPUT_FAIL-ON-FINDINGS': 'true',
    'INPUT_T3-CODE-LINKS': 'true',
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_REPOSITORY: 'octocat/hello-world',
    GITHUB_EVENT_NAME: 'push',
  });

  const code = await run(env);
  assert.equal(code, 0, 'the warning of sentinel-lint 0.21.0 is below the error threshold');

  const outputs = readOutputs(outputFile);
  const sarif = JSON.parse(fs.readFileSync(outputs.get('sarif-file'), 'utf8'));
  const direct = sarif.runs[0].results.find((entry) => entry.ruleId === 'actions/script-injection');
  assert.ok(direct, 'the fixture must produce actions/script-injection');
  assert.equal(direct.level, 'warning');
  assert.equal(direct.properties.severity, 'warning');
  assert.match(direct.message.text, /write access/);

  const summary = fs.readFileSync(summaryFile, 'utf8');
  assert.ok(summary.includes('| Severity | Rule | Location | Message | Note | T3 Code |'));
  assert.ok(summary.includes('write access'), 'the T3 job summary must show the note');
  const prompts = [...summary.matchAll(/prompt=([^&)]+)/g)].map((match) => decodeURIComponent(match[1]));
  assert.ok(prompts.length >= 1);
  for (const prompt of prompts) {
    assert.ok(!prompt.includes('write access'), 'a note must not enter a T3 draft prompt');
    assert.ok(prompt.includes('in the file "target/.github/workflows/dispatch.yml"'), 'the safe repository path must stay in a T3 draft prompt');
  }
});

test('hostile action text stays copyable in a real text overview and SARIF report', { skip: SKIP }, async (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-it-hostile-actions-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const workflows = path.join(workspace, 'target', '.github', 'workflows');
  fs.mkdirSync(workflows, { recursive: true });
  const hostileA = 'octocat/::add-mask:: ::set-output <img src=x> @everyone https://evil.example [ref][id]\u202e';
  const hostileB = 'octocat/second::add-mask:: <b>@everyone www.evil.example [x][y]';
  const steps = [];
  for (let index = 0; index < 18; index += 1) {
    steps.push(`      - uses: "${index % 2 === 0 ? hostileA : hostileB}"`);
  }
  fs.writeFileSync(
    path.join(workflows, 'hostile.yml'),
    ['name: hostile-actions', 'on: push', 'jobs:', '  scan:', '    runs-on: ubuntu-latest', '    steps:', ...steps, ''].join('\n'),
    'utf8',
  );

  const textRun = makeEnv(workspace, { INPUT_FORMAT: 'text', 'INPUT_FAIL-ON-FINDINGS': 'false' });
  assert.equal(await run(textRun.env), 0);
  const text = fs.readFileSync(readOutputs(textRun.outputFile).get('report-file'), 'utf8');
  assert.ok(text.includes('Findings by rule:'), 'the invented workflow must produce a long report overview');
  assert.match(text, /npx sentinel-lint@0\.20\.0 explain [a-z0-9/-]+/, 'the installed rule reference must select a real explain command');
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

  const sarifRun = makeEnv(workspace, { INPUT_FORMAT: 'sarif', 'INPUT_FAIL-ON-FINDINGS': 'false' });
  assert.equal(await run(sarifRun.env), 0);
  const sarif = JSON.parse(fs.readFileSync(readOutputs(sarifRun.outputFile).get('sarif-file'), 'utf8'));
  const messages = sarif.runs[0].results.map((entry) => entry.message.text).join('\n');
  assert.ok(messages.includes('::add-mask::'), 'the hostile action must reach this test as scan data');
  assert.ok(messages.includes('::set-output'));
  assert.ok(messages.includes('<img src=x>'));
  assert.ok(messages.includes('<b>@everyone'));
  assert.ok(messages.includes('@everyone'));
  assert.ok(messages.includes('//evil.example'));
  assert.ok(messages.includes('www.evil.example'));
  assert.ok(messages.includes('[ref][id]'));
  assert.ok(messages.includes('[x][y]'));
  assert.ok(!messages.includes('\u202e'));
  assert.ok(!messages.includes(': :add-mask: :'));
});

test('a hostile repository with huge action names cannot overflow the job summary', { skip: SKIP }, async (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-it-hostile-summary-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const workflows = path.join(workspace, 'target', '.github', 'workflows');
  fs.mkdirSync(workflows, { recursive: true });

  const hugeNames = [];
  for (let fileIndex = 0; fileIndex < 5; fileIndex += 1) {
    const hugeName = `octocat/${'a'.repeat(229990)}${fileIndex}@main`;
    hugeNames.push(hugeName);
    const steps = [`      - uses: ${hugeName}`];
    for (let index = 0; index < 10; index += 1) {
      steps.push(`      - uses: octocat/tool-${fileIndex}-${index}@main`);
    }
    const workflow = [
      'name: hostile-summary',
      'on: push',
      'jobs:',
      '  scan:',
      '    runs-on: ubuntu-latest',
      '    steps:',
      ...steps,
      '',
    ].join('\n');
    assert.ok(Buffer.byteLength(workflow, 'utf8') < 1024 * 1024, 'each invented workflow must stay scannable');
    fs.writeFileSync(path.join(workflows, `hostile-${fileIndex}.yml`), workflow, 'utf8');
  }

  const summaryFile = path.join(workspace, 'github-summary.md');
  const { env } = makeEnv(workspace, {
    INPUT_FORMAT: 'json',
    'INPUT_FAIL-ON-FINDINGS': 'false',
    'INPUT_T3-CODE-LINKS': 'true',
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_REPOSITORY: 'octocat/hello-world',
    GITHUB_EVENT_NAME: 'push',
  });

  const code = await run(env);
  assert.equal(code, 0);
  const summary = fs.readFileSync(summaryFile, 'utf8');
  const bytes = Buffer.byteLength(summary, 'utf8');
  assert.ok(bytes <= SUMMARY_SOFT_CAP, `summary is ${bytes} bytes`);
  assert.ok(bytes < 1024 * 1024, 'GitHub rejects job summaries of 1 MiB or more');
  assert.ok(summary.includes('| Action that is not pinned | Places |'), 'the test must exercise the action count table');
  for (const hugeName of hugeNames) {
    assert.ok(!summary.includes(hugeName), 'a complete huge action name reached the summary');
  }
  assert.ok(!summary.includes('a'.repeat(201)), 'action names must be cut at 200 characters before escaping');
});

test('a configured rule severity keeps project-only inputs at the old threshold', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace(PROJECT_INPUT_FIXTURE);
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  fs.writeFileSync(
    path.join(workspace, 'target', '.sentinelrc.json'),
    `${JSON.stringify({ rules: { 'actions/script-injection': 'critical' } }, null, 2)}\n`,
    'utf8',
  );
  const { env, outputFile } = makeEnv(workspace, {
    INPUT_FORMAT: 'json',
    INPUT_SEVERITY: 'error',
    'INPUT_FAIL-ON-FINDINGS': 'true',
  });

  const code = await run(env);
  assert.equal(code, 1, 'the configured critical severity must reach the error threshold');

  const report = JSON.parse(fs.readFileSync(readOutputs(outputFile).get('report-file'), 'utf8'));
  const direct = report.findings.find((entry) => entry.ruleId === 'actions/script-injection');
  assert.ok(direct);
  assert.equal(direct.severity, 'critical');
  assert.match(direct.note, /write access/);
});

test('an incomplete scan writes SARIF, outputs scan-complete false and fails with findings visible', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace(INCOMPLETE_FIXTURE);
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, {
    INPUT_FORMAT: 'sarif',
    INPUT_SEVERITY: 'critical',
    'INPUT_FAIL-ON-FINDINGS': 'true',
  });

  const code = await run(env);
  assert.equal(code, 1, 'the scan is incomplete, so the step must fail even though no critical finding was reached');

  const outputs = readOutputs(outputFile);
  assert.equal(outputs.get('scan-complete'), 'false');
  const count = Number(outputs.get('findings-count'));
  assert.ok(count >= 1, 'the warning finding in the scanned workflow must still be reported');

  const sarif = JSON.parse(fs.readFileSync(outputs.get('sarif-file'), 'utf8'));
  assert.equal(sarif.runs[0].results.length, count);
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, false);
  assert.equal(sarif.runs[0].invocations[0].properties.complete, false);
  assert.ok(
    sarif.runs[0].invocations[0].toolExecutionNotifications.some(
      (entry) => entry.descriptor.id === 'file-limit' && entry.level === 'error',
    ),
    'the incomplete scan reason must become an error notification',
  );
});

test('fail-on-findings false keeps an incomplete scan green while preserving its state', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace(INCOMPLETE_FIXTURE);
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, {
    INPUT_FORMAT: 'json',
    INPUT_SEVERITY: 'critical',
    'INPUT_FAIL-ON-FINDINGS': 'false',
  });

  const code = await run(env);
  assert.equal(code, 0);

  const outputs = readOutputs(outputFile);
  assert.equal(outputs.get('scan-complete'), 'false');
  const report = JSON.parse(fs.readFileSync(outputs.get('report-file'), 'utf8'));
  assert.equal(report.summary.complete, false);
  assert.ok(report.incomplete.some((entry) => entry.code === 'file-limit'));
  assert.ok(report.findings.length >= 1, 'findings and incomplete coverage must both be present');
});

test('real related evidence and correlation categories survive the SARIF conversion', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace(RELATED_FIXTURE);
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, { INPUT_FORMAT: 'sarif', 'INPUT_FAIL-ON-FINDINGS': 'false' });

  const code = await run(env);
  assert.equal(code, 0);

  const outputs = readOutputs(outputFile);
  assert.equal(outputs.get('scan-complete'), 'true');
  const sarif = JSON.parse(fs.readFileSync(outputs.get('sarif-file'), 'utf8'));
  const chain = sarif.runs[0].results.find((entry) => entry.ruleId === 'chain/ci-to-agent-escalation');
  assert.ok(chain, 'the fixture must produce the repository correlation finding');
  assert.ok(Array.isArray(chain.relatedLocations) && chain.relatedLocations.length >= 2);
  assert.ok(
    chain.relatedLocations.some(
      (entry) => entry.physicalLocation.artifactLocation.uri === 'target/CLAUDE.md' && entry.properties.kind === 'agent/remote-shell',
    ),
  );
  assert.ok(
    chain.relatedLocations.some(
      (entry) => entry.physicalLocation.artifactLocation.uri === 'target/.github/workflows/ci.yml' &&
        entry.properties.kind === 'workflow/write-all-permissions',
    ),
  );
  const rule = sarif.runs[0].tool.driver.rules.find((entry) => entry.id === chain.ruleId);
  assert.ok(rule.properties.tags.includes('chain'));
  assert.equal(typeof rule.helpUri, 'string');
  assert.ok(rule.helpUri.startsWith('https://github.com/draarivpatel-ui/sentinel-lint/blob/main/docs/rules.md#'));
});

test('an explicit older scanner version keeps working', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env, outputFile } = makeEnv(workspace, {
    INPUT_VERSION: '0.2.0',
    INPUT_FORMAT: 'json',
    'INPUT_FAIL-ON-FINDINGS': 'false',
  });

  const code = await run(env);
  assert.equal(code, 0);

  const outputs = readOutputs(outputFile);
  assert.equal(outputs.get('scan-complete'), 'true');
  const report = JSON.parse(fs.readFileSync(outputs.get('report-file'), 'utf8'));
  assert.equal(report.tool.version, '0.2.0');
  assert.equal(report.reportVersion, 1);
});

test('converted SARIF matches the native scanner SARIF in result count and rule ids', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));

  const installDir = path.join(workspace, 'install');
  const root = await installSentinelLint({ version: '0.21.0', installDir });
  const bin = path.join(root, 'bin', 'sentinel-lint.mjs');
  const target = path.join(workspace, 'target');

  const jsonPath = path.join(workspace, 'native.json');
  const sarifPath = path.join(workspace, 'native.sarif');
  for (const args of [
    [bin, 'scan', target, '--format', 'json', '--output', jsonPath, '--fail-on', 'off'],
    [bin, 'scan', target, '--format', 'sarif', '--output', sarifPath, '--fail-on', 'off'],
  ]) {
    execFileSync(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  }

  const report = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
  const native = JSON.parse(fs.readFileSync(sarifPath, 'utf8'));
  const converted = jsonReportToSarif(report);

  assert.equal(converted.runs[0].results.length, native.runs[0].results.length);
  const nativeRuleIds = native.runs[0].results.map((r) => r.ruleId).sort();
  const convertedRuleIds = converted.runs[0].results.map((r) => r.ruleId).sort();
  assert.deepEqual(convertedRuleIds, nativeRuleIds);
  const nativeLevels = native.runs[0].results.map((r) => r.level).sort();
  const convertedLevels = converted.runs[0].results.map((r) => r.level).sort();
  assert.deepEqual(convertedLevels, nativeLevels);
  const nativeMessages = native.runs[0].results.map((r) => r.message.text).sort();
  const convertedMessages = converted.runs[0].results.map((r) => r.message.text).sort();
  assert.deepEqual(
    convertedMessages,
    nativeMessages.map(messageText).sort(),
    'converted SARIF must carry the native notes and then apply the action display hygiene',
  );
  assert.equal(
    converted.runs[0].invocations[0].executionSuccessful,
    native.runs[0].invocations[0].executionSuccessful,
  );
});

test('a malicious version input fails before any install or scan', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env } = makeEnv(workspace, { INPUT_VERSION: '0.2.0; echo pwned' });

  const code = await run(env);
  assert.equal(code, 1);
  assert.ok(!fs.existsSync(path.join(workspace, 'sentinel-lint.sarif')));
  assert.ok(!fs.existsSync(path.join(workspace, 'sentinel-lint-report.json')));
});

test('a path traversal input fails before any install or scan', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const { env } = makeEnv(workspace, { INPUT_PATH: '../../etc' });

  const code = await run(env);
  assert.equal(code, 1);
  assert.ok(!fs.existsSync(path.join(workspace, 'sentinel-lint.sarif')));
});

test('t3-code-links true writes a job summary with Open in T3 Code repo links', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const summaryFile = path.join(workspace, 'github-summary.md');
  const { env, outputFile } = makeEnv(workspace, {
    INPUT_FORMAT: 'json',
    'INPUT_T3-CODE-LINKS': 'true',
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_REPOSITORY: 'octocat/hello-world',
    GITHUB_EVENT_NAME: 'push',
  });

  const code = await run(env);
  assert.equal(code, 0);

  const summary = fs.readFileSync(summaryFile, 'utf8');
  assert.ok(summary.includes('| Severity | Rule | Location | Message | Note | T3 Code |'));
  assert.ok(summary.includes('[Open in T3 Code](https://app.t3.codes/new?prompt='));
  assert.ok(summary.includes('&repo=octocat/hello-world)'));

  // No prompt may carry a finding message or evidence out of the scan.
  const report = JSON.parse(fs.readFileSync(readOutputs(outputFile).get('report-file'), 'utf8'));
  const prompts = [...summary.matchAll(/prompt=([^&)]+)/g)].map((match) => decodeURIComponent(match[1]));
  assert.ok(prompts.length >= 1, 'the vulnerable fixture must produce at least one link');
  for (const prompt of prompts) {
    for (const entry of report.findings) {
      if (typeof entry.message === 'string' && entry.message.length >= 16) {
        assert.ok(!prompt.includes(entry.message), 'a prompt leaked a finding message');
      }
    }
    assert.ok(prompt.length <= 8000);
  }
});

test('t3-code-links on a pull_request event links the pull request from the event file', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const summaryFile = path.join(workspace, 'github-summary.md');
  const eventFile = path.join(workspace, 'event.json');
  fs.writeFileSync(eventFile, JSON.stringify({ pull_request: { number: 123 } }), 'utf8');
  const { env } = makeEnv(workspace, {
    'INPUT_T3-CODE-LINKS': 'true',
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_REPOSITORY: 'octocat/hello-world',
    GITHUB_EVENT_NAME: 'pull_request',
    GITHUB_EVENT_PATH: eventFile,
  });

  const code = await run(env);
  assert.equal(code, 0);
  const summary = fs.readFileSync(summaryFile, 'utf8');
  assert.ok(summary.includes('https://app.t3.codes/new?pr=octocat/hello-world/123&prompt='));
});

test('without t3-code-links no job summary is written even when GITHUB_STEP_SUMMARY is set', { skip: SKIP }, async (t) => {
  const workspace = makeWorkspace();
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const summaryFile = path.join(workspace, 'github-summary.md');
  const { env, outputFile } = makeEnv(workspace, {
    GITHUB_STEP_SUMMARY: summaryFile,
    GITHUB_REPOSITORY: 'octocat/hello-world',
  });

  const code = await run(env);
  assert.equal(code, 0);
  assert.ok(!fs.existsSync(summaryFile), 'no summary file may appear without the input');
  const outputs = readOutputs(outputFile);
  assert.ok(Number(outputs.get('findings-count')) >= 1);
});

test("rendered reports use repository paths for directory and file scan inputs", { skip: SKIP }, async (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "sla-it-render-paths-"));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  const target = path.join(workspace, "services", "api");
  fs.mkdirSync(target, { recursive: true });
  fs.copyFileSync(path.join(VULNERABLE_FIXTURE, "evil.mjs"), path.join(target, "evil.mjs"));
  fs.copyFileSync(path.join(PROJECT_INPUT_FIXTURE, "SECURITY.md"), path.join(target, "SECURITY.md"));
  const summaryFile = path.join(workspace, "summary.md");
  const actual = [];
  for (const inputPath of ["services/api", "services/api/evil.mjs"]) {
    fs.writeFileSync(summaryFile, "");
    const sarifRun = makeEnv(workspace, {
      INPUT_PATH: inputPath,
      INPUT_FORMAT: "sarif",
      "INPUT_FAIL-ON-FINDINGS": "false",
      "INPUT_T3-CODE-LINKS": "true",
      GITHUB_STEP_SUMMARY: summaryFile,
      GITHUB_REPOSITORY: "octocat/hello-world",
      GITHUB_EVENT_NAME: "push",
    });
    assert.equal(await run(sarifRun.env), 0);
    const sarif = JSON.parse(fs.readFileSync(readOutputs(sarifRun.outputFile).get("sarif-file"), "utf8"));
    const finding = sarif.runs[0].results.find((entry) => entry.ruleId === "repo/child-process-injection");
    const summary = fs.readFileSync(summaryFile, "utf8");
    const prompts = [...summary.matchAll(/prompt=([^&)]+)/g)].map((match) => decodeURIComponent(match[1]));
    actual.push({
      inputPath,
      format: "sarif",
      uri: finding.locations[0].physicalLocation.artifactLocation.uri,
      line: finding.locations[0].physicalLocation.region.startLine,
      summaryLocation: summary.includes("services/api/evil&#46;mjs&#58;6&#58;10"),
      promptPath: prompts.some((prompt) => prompt.includes('in the file "services/api/evil.mjs"')),
    });
    const textRun = makeEnv(workspace, {
      INPUT_PATH: inputPath,
      INPUT_FORMAT: "text",
      "INPUT_FAIL-ON-FINDINGS": "false",
    });
    assert.equal(await run(textRun.env), 0);
    const text = fs.readFileSync(readOutputs(textRun.outputFile).get("report-file"), "utf8");
    actual.push({ inputPath, format: "text", fullPath: text.includes("services/api/evil.mjs:6:10") });
  }
  const jsonRun = makeEnv(workspace, {
    INPUT_PATH: "services/api",
    INPUT_FORMAT: "json",
    "INPUT_FAIL-ON-FINDINGS": "false",
  });
  assert.equal(await run(jsonRun.env), 0);
  const json = JSON.parse(fs.readFileSync(readOutputs(jsonRun.outputFile).get("report-file"), "utf8"));
  actual.push({ format: "json", file: json.findings[0].file });
  assert.deepEqual(actual, [
    { inputPath: "services/api", format: "sarif", uri: "services/api/evil.mjs", line: 6, summaryLocation: true, promptPath: true },
    { inputPath: "services/api", format: "text", fullPath: true },
    { inputPath: "services/api/evil.mjs", format: "sarif", uri: "services/api/evil.mjs", line: 6, summaryLocation: true, promptPath: true },
    { inputPath: "services/api/evil.mjs", format: "text", fullPath: true },
    { format: "json", file: "evil.mjs" },
  ]);
});

test('a finding about the whole repository names no file, and a workspace behind a link changes nothing', { skip: SKIP }, async (t) => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-it-link-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const target = path.join(base, 'real', 'services', 'api');
  fs.mkdirSync(target, { recursive: true });
  fs.copyFileSync(path.join(VULNERABLE_FIXTURE, 'evil.mjs'), path.join(target, 'evil.mjs'));
  const workspace = path.join(base, 'link');
  fs.symlinkSync(path.join(base, 'real'), workspace, 'junction');
  const { env, outputFile } = makeEnv(workspace, { INPUT_PATH: 'services/api', INPUT_FORMAT: 'text', 'INPUT_FAIL-ON-FINDINGS': 'false' });
  assert.equal(await run(env), 0);
  const text = fs.readFileSync(readOutputs(outputFile).get('report-file'), 'utf8');
  assert.match(text, /repo\/missing-security-policy/);
  assert.ok(!text.includes('.sentinelrc.json'), text);
  assert.ok(text.includes('services/api/evil.mjs:6:10'), text);
  assert.ok(!text.includes('../'), text);
});

test('a scan of .github or a part of it keeps the names that the scanner gives', { skip: SKIP }, async (t) => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-it-github-'));
  t.after(() => fs.rmSync(workspace, { recursive: true, force: true }));
  for (const base of ['', 'nested/']) {
    fs.mkdirSync(path.join(workspace, base, '.github', 'workflows'), { recursive: true });
    fs.writeFileSync(
      path.join(workspace, base, '.github', 'workflows', 'ci.yml'),
      'on: push\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hello\n',
    );
    for (const inputPath of ['.github', '.github/workflows', '.github/workflows/ci.yml']) {
      const { env, outputFile } = makeEnv(workspace, { INPUT_PATH: base + inputPath, 'INPUT_FAIL-ON-FINDINGS': 'false' });
      assert.equal(await run(env), 0);
      const sarif = JSON.parse(fs.readFileSync(readOutputs(outputFile).get('sarif-file'), 'utf8'));
      const finding = sarif.runs[0].results.find((entry) => entry.ruleId === 'actions/write-all-permissions');
      assert.equal(finding.locations[0].physicalLocation.artifactLocation.uri, `${base}.github/workflows/ci.yml`, base + inputPath);
    }
  }
});
