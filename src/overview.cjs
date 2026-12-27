'use strict';

/**
 * Shared ordering for long reports: the worst findings first, one line per
 * rule and a small breakdown of actions that are not pinned. This mirrors the
 * scanner's terminal and step summary ordering in the zero-dependency style
 * of this action.
 */

const { displayLine, singleLine } = require('./text.cjs');

const SEVERITY_RANK = Object.freeze({ info: 0, warning: 1, error: 2, critical: 3 });
const UNPINNED_ACTION = 'actions/unpinned-action';
const PAGE_ROWS = 50;

function severityRank(severity) {
  return Object.hasOwn(SEVERITY_RANK, severity) ? SEVERITY_RANK[severity] : -1;
}

function objectFindings(findings) {
  return (Array.isArray(findings) ? findings : []).filter((finding) => finding && typeof finding === 'object');
}

/** Findings that a baseline does not know. */
function openFindings(findings) {
  return objectFindings(findings).filter((finding) => finding.baselineState !== 'unchanged');
}

/** The worst findings first. Equal severities keep the report order. */
function worstFirst(findings) {
  return [...objectFindings(findings)].sort((left, right) => severityRank(right.severity) - severityRank(left.severity));
}

function countBy(items, keyOf) {
  const counts = new Map();
  for (const item of items) {
    const key = keyOf(item);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return counts;
}

function plural(count, singular) {
  return count === 1 ? singular : `${singular}s`;
}

/** Every action that is not pinned, with the number of places that use it. */
function countActions(findings, repository) {
  const names = objectFindings(findings)
    .map((finding) => {
      const match = String(finding.message ?? '').match(/^Third-party action "([^"]+)"/);
      return match === null ? undefined : match[1];
    })
    .filter((name) => name !== undefined);
  const own = typeof repository === 'string' && repository.length > 0 ? repository.toLowerCase() : undefined;
  const isOwn = (name) => own !== undefined && [`${own}/`, `${own}@`].some((start) => name.toLowerCase().startsWith(start));
  const others = names.filter((name) => !isOwn(name));
  return {
    actions: [...countBy(others, (name) => name)]
      .map(([name, places]) => ({ name, places }))
      .sort((left, right) => right.places - left.places),
    ownPlaces: names.length - others.length,
  };
}

/**
 * One entry per rule, the most severe rule first and then the one with the
 * most findings at that severity. Lower severities of the same rule are
 * counted behind it.
 */
function countRules(findings, repository) {
  const byRule = new Map();
  for (const finding of worstFirst(findings)) {
    if (!byRule.has(finding.ruleId)) byRule.set(finding.ruleId, []);
    byRule.get(finding.ruleId).push(finding);
  }
  return [...byRule]
    .map(([ruleId, found]) => {
      const [[severity, count], ...lower] = countBy(found, (finding) => finding.severity);
      return {
        ruleId,
        severity,
        count,
        lower: lower.map(([name, number]) => ({ severity: name, count: number })),
        total: found.length,
        ...(ruleId === UNPINNED_ACTION ? countActions(found, repository) : { actions: [], ownPlaces: 0 }),
      };
    })
    .sort((left, right) => severityRank(right.severity) - severityRank(left.severity) || right.count - left.count);
}

function isUrgent(finding) {
  return severityRank(finding.severity) >= severityRank('error');
}

/**
 * The scanner gained the explain command in 0.13.0. Pre-release versions are
 * treated conservatively as not having it, because the action cannot know
 * which feature state a pre-release carries.
 * @param {string} version exact scanner version chosen for the run
 * @returns {boolean}
 */
function supportsExplain(version) {
  const match = String(version).match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/);
  if (match === null || match[4] !== undefined) return false;
  const major = Number(match[1]);
  const minor = Number(match[2]);
  return major > 0 || minor >= 13;
}

/**
 * npx runs the exact scanner package already chosen for this action run, so
 * the suggested command does not depend on a sentinel-lint command already
 * being installed on the user's machine.
 * @param {string} ruleId
 * @param {string} scannerVersion
 * @returns {string | null}
 */
function explainCommand(ruleId, scannerVersion) {
  if (!supportsExplain(scannerVersion)) return null;
  return `npx sentinel-lint@${singleLine(scannerVersion)} explain ${singleLine(ruleId)}`;
}

/** Critical and error findings, those of one rule in one file as one entry. */
function urgentPlaces(findings) {
  const places = new Map();
  for (const finding of worstFirst(objectFindings(findings).filter(isUrgent))) {
    const key = JSON.stringify([finding.severity, finding.ruleId, finding.file ?? null]);
    const known = places.get(key);
    if (known === undefined) places.set(key, { finding, count: 1 });
    else known.count += 1;
  }
  return [...places.values()];
}

/**
 * Whether the open findings fill more than about one page in this action's
 * plain text layout. Reports written to files and logs have no terminal
 * height, so the scanner's fifty row page is the fixed limit.
 */
function needsOverview(report) {
  let rows = 0;
  for (const finding of openFindings(report && report.findings)) {
    rows += 3;
    if (typeof finding.note === 'string' && finding.note.length > 0) rows += 1;
    if (finding.fix) rows += 1;
    if (Array.isArray(finding.related)) rows += finding.related.filter((entry) => entry && typeof entry === 'object').length;
    if (rows > PAGE_ROWS) return true;
  }
  return false;
}

function locationFor(finding) {
  if (typeof finding.file !== 'string' || finding.file.length === 0) return '(repository)';
  return `${displayLine(finding.file)}:${finding.line}:${finding.column}`;
}

/**
 * Render the plain text overview lines used at the end of a long report.
 * The fixed limits match the widest terminal overview of the scanner: five
 * urgent places, twelve rules and five action names per rule.
 */
function renderOverviewLines(findings, { repository, scannerVersion, explainableRules } = {}) {
  const open = openFindings(findings);
  const places = urgentPlaces(open);
  const rules = countRules(open, repository);
  const lines = [];

  if (places.length > 0) {
    lines.push('Fix these first:');
    for (const { finding, count } of places.slice(0, 5)) {
      const severity = displayLine(finding.severity).toUpperCase().padEnd(8);
      const rule = displayLine(finding.ruleId) + (count > 1 ? `, ${count - 1} more in this file` : '');
      lines.push(`  ${severity}  ${locationFor(finding)}  ${rule}`);
    }
    const rest = places.slice(5).reduce((sum, place) => sum + place.count, 0);
    if (rest > 0) lines.push(`  ${rest} more critical or error ${plural(rest, 'finding')}`);
    lines.push('');
  }

  if (rules.length === 0) return lines;

  lines.push('Findings by rule:');
  const digits = Math.max(...rules.map((rule) => String(rule.count).length));
  const indent = ' '.repeat(2 + 8 + 2 + digits + 2);
  for (const rule of rules.slice(0, 12)) {
    const severity = displayLine(rule.severity).toUpperCase().padEnd(8);
    const lower = rule.lower.map((entry) => `, ${entry.count} more as ${displayLine(entry.severity)}`).join('');
    const hasList = rule.actions.length + (rule.ownPlaces > 0 ? 1 : 0) > 1;
    const actions = hasList ? ', by action:' : '';
    lines.push(`  ${severity}  ${String(rule.count).padStart(digits)}  ${displayLine(rule.ruleId)}${lower}${actions}`);
    if (!hasList) continue;

    const shown = rule.actions.slice(0, 5);
    const room = String(Math.max(rule.ownPlaces, ...shown.map((action) => action.places))).length;
    for (const { name, places: used } of shown) {
      lines.push(`${indent}${String(used).padStart(room)} ${plural(used, 'place').padEnd(6)}  ${displayLine(name)}`);
    }
    const more = rule.actions.length - shown.length;
    if (more > 0) lines.push(`${indent}${more} more ${plural(more, 'action')}`);
    if (rule.ownPlaces > 0) {
      lines.push(`${indent}${String(rule.ownPlaces).padStart(room)} ${plural(rule.ownPlaces, 'place')} with actions of this repository itself`);
    }
  }
  const hidden = rules.length - 12;
  if (hidden > 0) lines.push(`  ${hidden} more ${plural(hidden, 'rule')}`);

  const known = explainableRules instanceof Set ? explainableRules : new Set(Array.isArray(explainableRules) ? explainableRules : []);
  const explainable = rules.find((rule) => known.has(rule.ruleId));
  const next = explainable === undefined ? null : explainCommand(explainable.ruleId, scannerVersion);
  if (next !== null) lines.push('', 'Next, read what the first rule means and how to fix it:', `  ${next}`);
  return lines;
}

module.exports = {
  PAGE_ROWS,
  UNPINNED_ACTION,
  severityRank,
  openFindings,
  worstFirst,
  countRules,
  needsOverview,
  renderOverviewLines,
  supportsExplain,
};
