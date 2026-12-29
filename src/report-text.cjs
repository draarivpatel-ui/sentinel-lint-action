'use strict';

/**
 * Plain text rendering of a sentinel-lint JSON scan report.
 *
 * The scanner's own terminal format is designed for an interactive console.
 * This renderer produces a deterministic plain text document from the machine
 * readable report, suitable for build logs and artifacts.
 */

const fs = require('node:fs');
const path = require('node:path');

const { needsOverview, openFindings, renderOverviewLines } = require('./overview.cjs');
const { singleLine } = require('./text.cjs');

const SEVERITY_ORDER = Object.freeze({ critical: 0, error: 1, warning: 2, info: 3 });

function compareFindings(a, b) {
  const sev = (SEVERITY_ORDER[a.severity] === undefined ? 4 : SEVERITY_ORDER[a.severity]) -
    (SEVERITY_ORDER[b.severity] === undefined ? 4 : SEVERITY_ORDER[b.severity]);
  if (sev !== 0) return sev;
  const fileA = a.file || '';
  const fileB = b.file || '';
  if (fileA !== fileB) return fileA < fileB ? -1 : 1;
  if ((a.line || 0) !== (b.line || 0)) return (a.line || 0) - (b.line || 0);
  return String(a.ruleId) < String(b.ruleId) ? -1 : 1;
}

function locationFor(entry) {
  return entry.file ? `${entry.file}:${entry.line}:${entry.column}` : 'repository';
}

function diagnosticKey(entry) {
  return `${entry.code}|${entry.ruleId || ''}|${entry.message}`;
}

/**
 * Read the rule ids that the installed scanner's explain command can answer.
 * They are the headings of the rules reference inside the exact downloaded
 * package, so plugin rules and invented report ids never receive a command
 * that would only exit with "unknown rule id". A missing or unreadable file
 * safely means no explain suggestion.
 * @param {string} packageRoot root of the verified scanner package
 * @returns {Set<string>}
 */
function readExplainableRules(packageRoot) {
  const ids = new Set();
  if (typeof packageRoot !== 'string' || packageRoot.length === 0) return ids;
  let document;
  try {
    document = fs.readFileSync(path.join(packageRoot, 'docs', 'rules.md'), 'utf8');
  } catch {
    return ids;
  }
  for (const match of document.matchAll(/^## ([a-z][a-z0-9]*(?:-[a-z0-9]+)*\/[a-z][a-z0-9]*(?:-[a-z0-9]+)*)[ 	]*$/gm)) {
    ids.add(match[1]);
  }
  return ids;
}

/**
 * Render the report as plain text with a trailing newline.
 * @param {object} report parsed sentinel-lint JSON report
 * @param {object} [options]
 * @param {string} [options.repository] owner/name used only to group first-party unpinned actions
 * @param {string} [options.scannerVersion] exact scanner version chosen for this run
 * @param {Set<string>} [options.explainableRules] rule ids present in the installed scanner documentation
 * @returns {string}
 */
function renderTextReport(report, options = {}) {
  const version = report.tool && report.tool.version ? report.tool.version : 'unknown';
  const summary = report.summary || {};
  const count = typeof summary.findings === 'number' ? summary.findings : report.findings.length;
  const files = typeof summary.filesScanned === 'number' ? summary.filesScanned : 0;

  const lines = [];
  lines.push(`sentinel-lint ${version} scan report`);
  lines.push(`${count} ${count === 1 ? 'finding' : 'findings'} in ${files} ${files === 1 ? 'file' : 'files'}`);
  lines.push('');

  if (summary.bySeverity && typeof summary.bySeverity === 'object') {
    const parts = [];
    for (const severity of ['critical', 'error', 'warning', 'info']) {
      const n = summary.bySeverity[severity] || 0;
      if (n > 0) parts.push(`${n} ${severity}`);
    }
    if (parts.length > 0) {
      lines.push(`severity breakdown: ${parts.join(', ')}`);
      lines.push('');
    }
  }

  const incomplete = Array.isArray(report.incomplete)
    ? report.incomplete.filter((reason) => reason && typeof reason === 'object')
    : [];
  if (incomplete.length > 0 || summary.complete === false) {
    if (incomplete.length === 0) {
      lines.push('incomplete scan: at least one part could not be checked, but the report did not name a reason');
    } else {
      lines.push(`incomplete scan: ${incomplete.length} ${incomplete.length === 1 ? 'part' : 'parts'} could not be checked`);
      for (const reason of incomplete) {
        const rule = reason.ruleId ? ` (${singleLine(reason.ruleId)})` : '';
        lines.push(`  ${singleLine(reason.code)}${rule}: ${singleLine(reason.message)}`);
      }
    }
    lines.push('');
  }

  const findings = [...report.findings].sort(compareFindings);
  for (const finding of findings) {
    lines.push(`${singleLine(finding.severity)}  ${singleLine(finding.ruleId)}  ${singleLine(locationFor(finding))}`);
    lines.push(`  ${singleLine(finding.message)}`);
    if (typeof finding.note === 'string' && finding.note.length > 0) lines.push(`  note: ${singleLine(finding.note)}`);
    if (finding.fix) lines.push(`  fix: ${singleLine(finding.fix)}`);
    if (Array.isArray(finding.related)) {
      for (const entry of finding.related) {
        if (!entry || typeof entry !== 'object') continue;
        const kind = entry.kind ? ` [${singleLine(entry.kind)}]` : '';
        lines.push(
          `  related${kind}: ${singleLine(locationFor(entry))}${entry.message ? `  ${singleLine(entry.message)}` : ''}`,
        );
      }
    }
    lines.push('');
  }

  const incompleteKeys = new Set(incomplete.map((reason) => diagnosticKey(reason)));
  const diagnostics = (Array.isArray(report.diagnostics) ? report.diagnostics : []).filter(
    (diagnostic) => diagnostic && typeof diagnostic === 'object' && !incompleteKeys.has(diagnosticKey(diagnostic)),
  );
  if (diagnostics.length > 0) {
    lines.push(`diagnostics: ${diagnostics.length}`);
    for (const diagnostic of diagnostics) {
      const rule = diagnostic.ruleId ? ` (${singleLine(diagnostic.ruleId)})` : '';
      lines.push(`  ${singleLine(diagnostic.code)}${rule}: ${singleLine(diagnostic.message)}`);
    }
    lines.push('');
  }

  if (findings.length === 0) {
    lines.push('no findings');
    lines.push('');
  }

  if (needsOverview(report)) {
    lines.push(
      ...renderOverviewLines(openFindings(report.findings), {
        repository: options.repository,
        scannerVersion: typeof options.scannerVersion === 'string' ? options.scannerVersion : version,
        explainableRules: options.explainableRules,
      }),
    );
  }

  return `${lines.join('\n').replace(/\n{3,}/g, '\n\n')}\n`;
}

module.exports = { renderTextReport, readExplainableRules };
