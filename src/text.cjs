'use strict';

/**
 * Shared text hygiene for values that come from the scanned repository.
 * Controls, line separators and the marks that reorder what a reader sees
 * become spaces. A CI runner reads "##[command]" anywhere in a log line as a
 * command, so that marker is broken up as well.
 */

const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g;

function singleLine(text) {
  return String(text ?? '').replace(UNSAFE, ' ').replace(/##\[/g, '## [');
}

/**
 * One line of scan-controlled text for a human-facing report, log or SARIF
 * message. Beyond control hygiene this breaks the markup and addressing
 * forms that a viewer can activate: workflow command markers, inline and
 * reference Markdown links, raw HTML tags, mentions and bare web addresses.
 * The text stays readable, but the dangerous form no longer parses as the
 * dangerous form.
 * @param {string} text
 * @returns {string}
 */
function displayLine(text) {
  return singleLine(text)
    .replace(/::/g, ': :')
    .replace(/\]\(/g, '] (')
    .replace(/\]\[/g, '] [')
    .replace(/<(?=\/?[A-Za-z!])/g, '< ')
    .replace(/(^|[^A-Za-z0-9_])@(?=[A-Za-z0-9-])/g, '$1@ ')
    .replace(/\b(https?):\/\//gi, '$1:/ /')
    .replace(/\bwww\./gi, 'www. ');
}

module.exports = { singleLine, displayLine };
