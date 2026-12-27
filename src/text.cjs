'use strict';

/**
 * Shared text hygiene for values that come from the scanned repository.
 * Controls, line separators and the marks that reorder what a reader sees
 * become spaces. The visible text is otherwise left exactly as the scanner
 * wrote it, because people copy these lines.
 */

const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/g;

function singleLine(text) {
  return String(text ?? '').replace(UNSAFE, ' ');
}

module.exports = { singleLine };
