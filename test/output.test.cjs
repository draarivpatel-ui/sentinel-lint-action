'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { error, info, notice, warning } = require('../src/output.cjs');

async function captured(fn) {
  const chunks = [];
  const original = process.stdout.write;
  process.stdout.write = (chunk) => {
    chunks.push(String(chunk));
    return true;
  };
  try {
    fn();
  } finally {
    process.stdout.write = original;
  }
  return chunks.join('');
}

test('log helpers neutralize hostile scan text before writing it', async () => {
  const hostile = '::add-mask:: ##[error] <img src=x> @everyone https://evil.example [ref][id] \u202e\nnext';
  for (const [fn, prefix] of [
    [error, '::error::'],
    [warning, '::warning::'],
    [notice, '::notice::'],
  ]) {
    const line = await captured(() => fn(hostile));
    assert.ok(line.startsWith(prefix));
    assert.ok(!line.includes('::add-mask::'));
    assert.ok(!line.includes('##[error]'));
    assert.ok(!line.includes('<img'));
    assert.ok(!line.includes('@everyone'));
    assert.ok(!line.includes('https://evil.example'));
    assert.ok(!line.includes('[ref][id]'));
    assert.ok(!line.includes('\u202e'));
    assert.equal(line.endsWith('\n'), true);
    assert.equal(line.trimEnd().includes('\n'), false, 'a newline must not terminate the workflow command early');
  }

  const plain = await captured(() => info(hostile));
  assert.ok(!plain.includes('::add-mask::'));
  assert.equal(plain.trimEnd().includes('\n'), false, 'info writes one sanitized line');
});
