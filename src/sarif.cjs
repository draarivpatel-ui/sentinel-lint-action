'use strict';

/**
 * Conversion of a sentinel-lint JSON report (reportVersion 1) into a valid
 * SARIF 2.1.0 log in pure zero-dependency Node.js.
 *
 * The JSON report carries every field a SARIF consumer needs: the tool
 * version, the active rule metadata (id, title, severity, category, CWE and
 * OWASP tags), each finding with its repository relative file, 1-based line
 * and column, message, remediation text and related evidence, and the scan
 * diagnostics and completeness state. The conversion is deterministic:
 * findings keep their scan order and rules are sorted like the scanner's own
 * SARIF reporter.
 */

const { createHash } = require('node:crypto');
const { singleLine } = require('./text.cjs');

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const SARIF_VERSION = '2.1.0';
const INFORMATION_URI = 'https://github.com/draarivpatel-ui/sentinel-lint';
const REPOSITORY_URI = '.sentinelrc.json';

class ReportError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ReportError';
  }
}

const LEVEL_BY_SEVERITY = Object.freeze({
  info: 'note',
  warning: 'warning',
  error: 'error',
  critical: 'error',
});

const SECURITY_SEVERITY = Object.freeze({
  info: '0.0',
  warning: '4.0',
  error: '7.0',
  critical: '9.0',
});

/**
 * Encode a repository relative path as a SARIF artifact URI. The result is
 * always relative: drive letters, leading slashes and dot segments are
 * removed so a malformed or hostile finding cannot publish an absolute host
 * path into a SARIF log attached to a code scanning alert. An empty result is
 * the repository wide configuration path, matching the scanner's own SARIF.
 * @param {string} filePath
 * @returns {string}
 */
function artifactUri(filePath) {
  const normalized = String(filePath)
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const segments = normalized
    .split('/')
    .filter((segment) => segment !== '' && segment !== '.' && segment !== '..')
    .map((segment) => encodeURIComponent(segment));
  return segments.length === 0 ? REPOSITORY_URI : segments.join('/');
}

/**
 * Stable fingerprint for a finding. It does not depend on the line number,
 * so a finding that moves within its file is still recognized as the same
 * issue by code scanning alert tracking.
 * @param {object} finding
 * @returns {string}
 */
function fingerprintFor(finding) {
  const message = finding.ruleId === 'mcp/invalid-config'
    ? String(finding.message).replace(/ at line \d+, column \d+\.$/, '.')
    : finding.message;
  const material = [finding.ruleId, finding.file || '', message].join('\u0000');
  return createHash('sha256').update(material, 'utf8').digest('hex').slice(0, 32);
}

/** Viewers turn "[text](target)" and "<https://...>" in a message into a link. */
function messageText(text) {
  return singleLine(text).replace(/\]\(/g, '] (').replace(/<(?=[a-z][a-z0-9+.-]*:)/gi, '< ');
}

function taxonomyTag(value) {
  return String(value)
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function sarifHelpUri(docsUrl) {
  if (typeof docsUrl !== 'string' || docsUrl.length === 0) return null;
  try {
    return new URL(docsUrl).href;
  } catch {
    return `${INFORMATION_URI}/blob/main/${docsUrl}`;
  }
}

function positiveLine(value) {
  return Number.isInteger(value) && value >= 1 ? value : 1;
}

function sarifLocation(entry) {
  const region = {
    startLine: positiveLine(entry.line),
    startColumn: positiveLine(entry.column),
  };
  if (Number.isInteger(entry.endLine) && entry.endLine >= region.startLine) region.endLine = entry.endLine;
  if (Number.isInteger(entry.endColumn) && entry.endColumn >= 1) region.endColumn = entry.endColumn;
  return {
    physicalLocation: {
      artifactLocation: { uri: artifactUri(entry.file || '.') },
      region,
    },
  };
}

function sarifRule(rule, fallbackDocsUrl, fallbackFix) {
  const category = rule.category || 'repo';
  const tags = new Set(['security', category]);
  if (typeof rule.cwe === 'string' && rule.cwe.startsWith('CWE-')) {
    tags.add(`cwe-${rule.cwe.slice(4).toLowerCase()}`);
  }
  const owasp = Array.isArray(rule.owasp) ? rule.owasp : [];
  for (const entry of owasp) {
    const tag = taxonomyTag(entry);
    if (tag.length > 0) tags.add(`owasp-${tag}`);
  }

  const securitySeverity =
    typeof rule.securitySeverity === 'string' && /^\d+(?:\.\d+)?$/.test(rule.securitySeverity)
      ? rule.securitySeverity
      : SECURITY_SEVERITY[rule.severity] || '4.0';
  const descriptor = {
    id: rule.id,
    name: String(rule.id).replace(/[^A-Za-z0-9]+/g, '_'),
    shortDescription: { text: rule.title || rule.id },
    defaultConfiguration: { level: LEVEL_BY_SEVERITY[rule.severity] || 'warning' },
    properties: {
      tags: [...tags],
      precision: 'high',
      'security-severity': securitySeverity,
    },
  };
  const rationale = typeof rule.rationale === 'string' ? rule.rationale : '';
  const fix = typeof rule.fix === 'string' && rule.fix.length > 0 ? rule.fix : fallbackFix;
  if (rationale.length > 0) {
    descriptor.fullDescription = { text: rationale };
    descriptor.help = { text: fix ? `${rationale}\n\nRemediation: ${fix}` : rationale };
  } else if (fix) {
    descriptor.help = { text: `Remediation: ${fix}` };
  }
  const helpUri = sarifHelpUri(rule.docsUrl || fallbackDocsUrl);
  if (helpUri !== null) descriptor.helpUri = helpUri;
  if (rule.cwe) descriptor.properties.cwe = rule.cwe;
  if (owasp.length > 0) descriptor.properties.owasp = [...owasp];
  return descriptor;
}

function sarifResult(finding, ruleIndex) {
  const note = typeof finding.note === 'string' && finding.note.length > 0 ? finding.note : null;
  const relatedLocations = (Array.isArray(finding.related) ? finding.related : [])
    .filter((entry) => entry && typeof entry === 'object')
    .map((entry, index) => {
      const location = {
        id: index + 1,
        ...sarifLocation(entry),
        message: { text: messageText(entry.message || '') },
      };
      if (entry.kind !== undefined) location.properties = { kind: String(entry.kind) };
      return location;
    });

  const result = {
    ruleId: finding.ruleId,
    level: LEVEL_BY_SEVERITY[finding.severity] || 'warning',
    message: { text: messageText(note === null ? finding.message : `${finding.message} ${note}`) },
    locations: [sarifLocation(finding)],
    partialFingerprints: {
      'sentinelLintFindingHash/v1': fingerprintFor(finding),
    },
    properties: {
      severity: finding.severity,
      category: finding.category || 'repo',
    },
  };
  if (ruleIndex !== undefined) result.ruleIndex = ruleIndex;
  if (finding.baselineState !== undefined) result.baselineState = finding.baselineState;
  if (relatedLocations.length > 0) result.relatedLocations = relatedLocations;
  if (finding.cwe) result.properties.cwe = finding.cwe;
  if (finding.fix) result.properties.fix = finding.fix;
  return result;
}

/**
 * Convert a parsed sentinel-lint JSON report into a SARIF 2.1.0 object.
 * @param {object} report parsed JSON report of reportVersion 1
 * @returns {object} SARIF 2.1.0 log
 */
function jsonReportToSarif(report) {
  if (report === null || typeof report !== 'object') {
    throw new ReportError('the scan report is not a JSON object');
  }
  if (report.reportVersion !== 1) {
    throw new ReportError(
      `unsupported scan report version "${String(report.reportVersion)}"; expected reportVersion 1`,
    );
  }
  if (!Array.isArray(report.findings) || !Array.isArray(report.rules)) {
    throw new ReportError('the scan report is missing its findings or rules arrays');
  }

  const rules = [...report.rules].sort((left, right) => {
    const leftId = String(left && left.id);
    const rightId = String(right && right.id);
    return leftId < rightId ? -1 : leftId > rightId ? 1 : 0;
  });
  const ruleIndexById = new Map();
  rules.forEach((rule, index) => {
    if (!ruleIndexById.has(rule.id)) ruleIndexById.set(rule.id, index);
  });

  const docsUrlByRuleId = new Map();
  const fixByRuleId = new Map();
  for (const finding of report.findings) {
    if (!finding || typeof finding !== 'object') continue;
    if (typeof finding.docsUrl === 'string' && !docsUrlByRuleId.has(finding.ruleId)) {
      docsUrlByRuleId.set(finding.ruleId, finding.docsUrl);
    }
    if (typeof finding.fix === 'string' && finding.fix.length > 0 && !fixByRuleId.has(finding.ruleId)) {
      fixByRuleId.set(finding.ruleId, finding.fix);
    }
  }

  const summary = report.summary && typeof report.summary === 'object' ? report.summary : {};
  const incomplete = Array.isArray(report.incomplete)
    ? report.incomplete.filter((reason) => reason && typeof reason === 'object')
    : [];
  const diagnostics = Array.isArray(report.diagnostics)
    ? report.diagnostics.filter((diagnostic) => diagnostic && typeof diagnostic === 'object')
    : [];
  const complete = incomplete.length === 0 && summary.complete !== false;
  const ruleErrors = Number.isInteger(summary.ruleErrors) && summary.ruleErrors >= 0 ? summary.ruleErrors : 0;
  const diagnosticKey = (entry) => JSON.stringify([entry.code, entry.ruleId, entry.message]);
  const incompleteKeys = new Set(incomplete.map(diagnosticKey));
  const reportedKeys = new Set(diagnostics.map(diagnosticKey));
  const notifications = [...diagnostics, ...incomplete.filter((reason) => !reportedKeys.has(diagnosticKey(reason)))].map((diagnostic) => ({
    level: incompleteKeys.has(diagnosticKey(diagnostic)) ? 'error' : 'warning',
    message: { text: messageText(diagnostic.message || '') },
    descriptor: { id: String(diagnostic.code || 'diagnostic') },
    properties: { ...(diagnostic.ruleId === undefined ? {} : { ruleId: diagnostic.ruleId }) },
  }));

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: 'sentinel-lint',
            version: report.tool && report.tool.version ? report.tool.version : 'unknown',
            informationUri: INFORMATION_URI,
            rules: rules.map((rule) => sarifRule(
              rule,
              docsUrlByRuleId.get(rule.id),
              fixByRuleId.get(rule.id),
            )),
          },
        },
        invocations: [
          {
            executionSuccessful: ruleErrors === 0 && complete,
            endTimeUtc: new Date(0).toISOString(),
            toolExecutionNotifications: notifications,
            properties: {
              filesScanned: Number.isInteger(summary.filesScanned) ? summary.filesScanned : 0,
              complete,
              suppressed: Number.isInteger(summary.suppressed) ? summary.suppressed : 0,
            },
          },
        ],
        results: report.findings.map((finding) => sarifResult(finding, ruleIndexById.get(finding.ruleId))),
        properties: {
          severityCounts: { ...(summary.bySeverity && typeof summary.bySeverity === 'object' ? summary.bySeverity : {}) },
          suppressed: Number.isInteger(summary.suppressed) ? summary.suppressed : 0,
          ...(report.baseline && typeof report.baseline === 'object' ? { baseline: report.baseline } : {}),
        },
      },
    ],
  };
}

/**
 * Serialize a SARIF log with a trailing newline, matching the byte layout
 * code scanning tooling expects on disk.
 * @param {object} sarif
 * @returns {string}
 */
function serializeSarif(sarif) {
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

module.exports = {
  ReportError,
  SARIF_SCHEMA,
  SARIF_VERSION,
  INFORMATION_URI,
  artifactUri,
  fingerprintFor,
  messageText,
  jsonReportToSarif,
  serializeSarif,
};
