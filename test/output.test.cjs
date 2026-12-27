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

test('a plain log line cannot carry a runner command', async () => {
  const line = await captured(() => info('scanning target ##[error]now'));
  assert.equal(line, 'scanning target ## [error]now\n');
});

test('log helpers clean control characters and keep fixed prefixes without changing visible text', async () => {
  const hostile = '::add-mask:: ##[error] <img src=x> @everyone https://evil.example [ref][id] \u202e\nnext';
  for (const [fn, prefix] of [
    [error, '::error::'],
    [warning, '::warning::'],
    [notice, '::notice::'],
  ]) {
    const line = await captured(() => fn(hostile));
    assert.ok(line.startsWith(prefix));
    assert.ok(line.includes('::add-mask::'));
    assert.ok(line.includes('##[error]'));
    assert.ok(line.includes('<img src=x>'));
    assert.ok(line.includes('@everyone'));
    assert.ok(line.includes('https://evil.example'));
    assert.ok(line.includes('[ref][id]'));
    assert.ok(!line.includes('\u202e'));
    assert.equal(line.endsWith('\n'), true);
    assert.equal(line.trimEnd().includes('\n'), false, 'a newline must not terminate the workflow command early');
  }

  const plain = await captured(() => info(`sentinel-lint-action: ${hostile}`));
  assert.ok(plain.startsWith('sentinel-lint-action: '), 'info text keeps its fixed prefix before repository text');
  assert.ok(plain.includes('::add-mask::'));
  assert.equal(plain.trimEnd().includes('\n'), false, 'info writes one cleaned line');
});
