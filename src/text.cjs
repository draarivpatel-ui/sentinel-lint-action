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

module.exports = { singleLine };
