'use strict';

/**
 * Entrypoint of the sentinel-lint GitHub Action.
 *
 * Pipeline: validate every input, download the exact published sentinel-lint
 * tarball with sha512 integrity verification into an isolated directory, run
 * one scan in the machine readable JSON format, render the requested report
 * format in pure zero-dependency Node.js, publish step outputs, and fail the
 * step when findings reach the fail threshold or the scan is incomplete.
 */

const { randomUUID } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { InputError, readInputs, validateScanPath } = require('./inputs.cjs');
const { InstallError, installSentinelLint } = require('./install.cjs');
const {
  ScanError,
  SCAN_EXIT,
  runScan,
  findingsCount,
  incompleteReasons,
  scanIsComplete,
  describeIncomplete,
} = require('./scan.cjs');
const { ReportError, jsonReportToSarif, serializeSarif } = require('./sarif.cjs');
const { renderTextReport, readExplainableRules } = require('./report-text.cjs');
const { locationFor, openFindings, renderOverviewLines, worstFirst } = require('./overview.cjs');
const { writeJobSummary } = require('./t3-summary.cjs');
const { singleLine } = require('./text.cjs');
const { info, error, notice, warning, writeOutput } = require('./output.cjs');

const REPORT_BASENAMES = Object.freeze({
  text: 'sentinel-lint-report.txt',
  json: 'sentinel-lint-report.json',
  sarif: 'sentinel-lint.sarif',
});

// A longer list hides the end of the log, where a person looks first.
const MAX_LOG_LINES = 300;
const MAX_LOG_FINDINGS = 200;

/**
 * Print the findings into the log. The report file is gone with the runner
 * unless a later step keeps it, so a red step has to say itself what it found.
 * The lines hold text of the scanned repository, so the runner is told to read
 * no commands until the random token comes. A long report gets one line for
 * each finding, the worst first.
 * @returns {string} what the log holds, for the last message of the step
 */
function logFindings(report, reportBasename, options) {
  let said = 'the log above lists them';
  let lines = renderTextReport(report, options).trimEnd().split('\n');
  if (lines.length > MAX_LOG_LINES) {
    const findings = worstFirst(openFindings(report.findings));
    lines = findings
      .slice(0, MAX_LOG_FINDINGS)
      .map((finding) => `${singleLine(finding.severity)}  ${singleLine(finding.ruleId)}  ${locationFor(finding)}`);
    if (findings.length > MAX_LOG_FINDINGS) {
      lines.push(`${findings.length - MAX_LOG_FINDINGS} more in ${reportBasename}`);
      said = `the log above lists the worst ${MAX_LOG_FINDINGS} of them, and ${reportBasename} has all`;
    }
    lines.push('', ...renderOverviewLines(findings, options), '', `What each finding means is in ${reportBasename}.`);
  }
  const token = randomUUID();
  process.stdout.write(`::stop-commands::${token}\n`);
  for (const line of lines) info(line);
  process.stdout.write(`::${token}::\n`);
  return said;
}

/**
 * The folder that the scanner names files from: the scanned one, and for .github or
 * anything in it the folder around .github. The same rule as in its src/walk.mjs.
 */
function reportFolder(scanPath) {
  const own = fs.statSync(scanPath).isDirectory() ? scanPath : path.dirname(scanPath);
  const segments = own.split(path.sep);
  const index = segments.lastIndexOf('.github');
  if (index <= 0) return own;
  const github = segments.slice(0, index + 1).join(path.sep);
  if (fs.existsSync(path.join(github, '.git')) || fs.existsSync(path.join(github, '.github'))) return own;
  return segments.slice(0, index).join(path.sep) || path.sep;
}

/** A copy of the report whose findings name each file from the root of the workspace. */
function reportForRendering(report, workspace, scanPath) {
  if (!report || !Array.isArray(report.findings)) return report;
  const root = reportFolder(scanPath);
  // The scan path has its links resolved, so the workspace needs the same.
  const realWorkspace = fs.realpathSync.native(workspace);
  const relativeEntry = (entry) => {
    // A finding about the whole repository names no file.
    if (!entry || typeof entry !== 'object' || typeof entry.file !== 'string' || entry.file === '' || entry.file === '.') return entry;
    const file = path.relative(realWorkspace, path.resolve(root, entry.file)).split(path.sep).join('/');
    return { ...entry, file };
  };
  return {
    ...report,
    findings: report.findings.map((finding) => {
      if (!finding || typeof finding !== 'object') return finding;
      return {
        ...relativeEntry(finding),
        ...(Array.isArray(finding.related) ? { related: finding.related.map(relativeEntry) } : {}),
      };
    }),
  };
}

/**
 * Run the action. Resolves with the process exit code.
 * @param {object} env usually process.env
 * @returns {Promise<number>}
 */
async function run(env) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();

  let inputs;
  try {
    inputs = readInputs(env);
  } catch (err) {
    if (err instanceof InputError) {
      error(`invalid input: ${err.message}`);
      return 1;
    }
    throw err;
  }

  let scanPath;
  try {
    scanPath = validateScanPath(inputs.scanPathInput, workspace);
  } catch (err) {
    if (err instanceof InputError) {
      error(`invalid input: ${err.message}`);
      return 1;
    }
    throw err;
  }

  if (!fs.existsSync(scanPath)) {
    error(`scan path does not exist: ${inputs.scanPathInput}`);
    return 1;
  }

  info(`sentinel-lint-action: scanning ${inputs.scanPathInput} with sentinel-lint@${inputs.version}`);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-lint-action-'));
  try {
    const installDir = path.join(tempDir, 'install');
    let packageRoot;
    try {
      packageRoot = await installSentinelLint({ version: inputs.version, installDir });
    } catch (err) {
      if (err instanceof InstallError) {
        error(err.message);
        return 1;
      }
      throw err;
    }
    info(`sentinel-lint-action: installed sentinel-lint@${inputs.version} with verified integrity`);

    const jsonReportPath = path.join(tempDir, 'scan-report.json');
    const binPath = path.join(packageRoot, 'bin', 'sentinel-lint.mjs');
    try {
      scanPath = validateScanPath(inputs.scanPathInput, workspace);
    } catch (err) {
      if (err instanceof InputError) {
        error(`invalid input at scan launch: ${err.message}`);
        return 1;
      }
      throw err;
    }
    let scan;
    try {
      scan = runScan({
        binPath,
        scanPath,
        severity: inputs.severity,
        failOnFindings: inputs.failOnFindings,
        jsonReportPath,
        cwd: workspace,
      });
    } catch (err) {
      if (err instanceof ScanError) {
        error(err.message);
        return 1;
      }
      throw err;
    }

    const count = findingsCount(scan.report);
    const incomplete = incompleteReasons(scan.report);
    const complete = scanIsComplete(scan.report, scan.exitCode);

    const renderReport = reportForRendering(scan.report, workspace, scanPath);
    const textOptions = {
      repository: env.GITHUB_REPOSITORY,
      scannerVersion: inputs.version,
      explainableRules: readExplainableRules(packageRoot),
    };
    const reportBasename = REPORT_BASENAMES[inputs.format];
    const reportFile = path.join(workspace, reportBasename);
    if (inputs.format === 'json') {
      fs.copyFileSync(jsonReportPath, reportFile);
    } else if (inputs.format === 'sarif') {
      let sarifText;
      try {
        sarifText = serializeSarif(jsonReportToSarif(renderReport));
      } catch (err) {
        if (err instanceof ReportError) {
          error(`could not convert the scan report to SARIF: ${err.message}`);
          return 1;
        }
        throw err;
      }
      fs.writeFileSync(reportFile, sarifText, 'utf8');
    } else {
      fs.writeFileSync(
        reportFile,
        renderTextReport(renderReport, textOptions),
        'utf8',
      );
    }

    writeOutput(env, 'findings-count', String(count));
    writeOutput(env, 'report-file', reportFile);
    writeOutput(env, 'sarif-file', inputs.format === 'sarif' ? reportFile : '');
    writeOutput(env, 'scan-complete', complete ? 'true' : 'false');

    const summary = scan.report.summary || {};
    info(
      `sentinel-lint-action: ${count} ${count === 1 ? 'finding' : 'findings'} in ` +
        `${typeof summary.filesScanned === 'number' ? summary.filesScanned : 0} files; ` +
        `report written to ${reportBasename}`,
    );

    const said = count > 0 ? logFindings(renderReport, reportBasename, textOptions) : `see ${reportBasename}`;

    if (inputs.t3CodeLinks) {
      try {
        if (writeJobSummary(env, renderReport)) {
          info('sentinel-lint-action: job summary written with Open in T3 Code draft links');
        }
      } catch (err) {
        // A summary failure is a warning only; the scan result stands.
        warning(
          `sentinel-lint-action: could not write the job summary: ${
            err && err.message ? err.message : String(err)
          }`,
        );
      }
    }

    let failed = false;
    if (scan.exitCode === SCAN_EXIT.findings) {
      error(
        `sentinel-lint found findings at or above the "${inputs.severity}" severity threshold; ` +
          said,
      );
      failed = true;
    }

    if (!complete) {
      const message = `sentinel-lint ${describeIncomplete(incomplete)}`;
      if (inputs.failOnFindings) {
        error(message);
        failed = true;
      } else {
        notice(message);
      }
    }
    if (failed) return 1;

    const findings = `${count} ${count === 1 ? 'finding' : 'findings'}`;
    if (!inputs.failOnFindings) {
      const status = complete ? 'completed' : 'incomplete';
      notice(`scan ${status}: ${findings}; the step stays green because fail-on-findings is false`);
    } else {
      notice(`scan completed: ${findings}, none at or above the "${inputs.severity}" fail threshold`);
    }
    return 0;
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // A read-only file inside the temp tree must not mask the scan result.
    }
  }
}

if (require.main === module) {
  run(process.env).then(
    (code) => {
      process.exitCode = code;
    },
    (err) => {
      error(`sentinel-lint-action failed unexpectedly: ${err && err.stack ? err.stack : String(err)}`);
      process.exitCode = 1;
    },
  );
}

module.exports = { run, REPORT_BASENAMES };
