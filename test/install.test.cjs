'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const os = require('node:os');
const path = require('node:path');
const fs = require('node:fs');
const zlib = require('node:zlib');
const { once } = require('node:events');
const { createHash } = require('node:crypto');

const TAR_CAP_BYTES = 256 * 1024 * 1024;
const TEST_VERSION = '9.9.9';
const TARBALL_URL = `https://registry.npmjs.org/sentinel-lint/-/sentinel-lint-${TEST_VERSION}.tgz`;

async function gzipZeroBytes(totalBytes) {
  const gzip = zlib.createGzip({ level: 9 });
  const chunks = [];
  gzip.on('data', (chunk) => chunks.push(chunk));
  const finished = new Promise((resolve, reject) => {
    gzip.once('end', resolve);
    gzip.once('error', reject);
  });
  const chunk = Buffer.alloc(Math.min(1024 * 1024, totalBytes));
  let remaining = totalBytes;
  while (remaining > 0) {
    const size = Math.min(chunk.length, remaining);
    remaining -= size;
    const piece = chunk.subarray(0, size);
    if (remaining === 0) {
      gzip.end(piece);
    } else if (!gzip.write(piece)) {
      await once(gzip, 'drain');
    }
  }
  await finished;
  return Buffer.concat(chunks);
}

function headerBlock(name, size, typeByte) {
  const header = Buffer.alloc(512);
  header.write(name.slice(0, 100), 0, 'utf8');
  header.write('0000644\0', 100, 'utf8');
  header.write('0000000\0', 108, 'utf8');
  header.write('0000000\0', 116, 'utf8');
  header.write(size.toString(8).padStart(11, '0') + '\0', 124, 'utf8');
  header.write('00000000000\0', 136, 'utf8');
  header.write('        ', 148, 'utf8');
  header.write(String.fromCharCode(typeByte), 156, 'utf8');
  header.write('ustar\0', 257, 'utf8');
  header.write('00', 263, 'utf8');
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 'utf8');
  return header;
}

function fileEntry(name, content) {
  const body = Buffer.from(content, 'utf8');
  const header = headerBlock(name, body.length, 0x30);
  const padded = Buffer.alloc(Math.ceil(body.length / 512) * 512);
  body.copy(padded);
  return Buffer.concat([header, padded]);
}

function endBlocks() {
  return Buffer.alloc(1024);
}

function packageTarball() {
  const manifest = JSON.stringify({ name: 'sentinel-lint', version: TEST_VERSION, dependencies: {} });
  const bin = '#!/usr/bin/env node\nprocess.exit(0);\n';
  const tar = Buffer.concat([
    fileEntry('package/package.json', manifest),
    fileEntry('package/bin/sentinel-lint.mjs', bin),
    endBlocks(),
  ]);
  return zlib.gzipSync(tar);
}

function loadInstallForTarball(t, tarball) {
  const integrity = `sha512-${createHash('sha512').update(tarball).digest('base64')}`;
  const registry = require('../src/registry.cjs');
  const installPath = require.resolve('../src/install.cjs');
  delete require.cache[installPath];
  const originalFetchDistInfo = registry.fetchDistInfo;
  const originalGetBuffer = registry.getBuffer;
  registry.fetchDistInfo = async () => ({ tarball: TARBALL_URL, integrity, shasum: '' });
  registry.getBuffer = async (url) => {
    assert.equal(url, TARBALL_URL);
    return tarball;
  };
  t.after(() => {
    registry.fetchDistInfo = originalFetchDistInfo;
    registry.getBuffer = originalGetBuffer;
    delete require.cache[installPath];
  });
  return require('../src/install.cjs');
}

test('install rejects a gzip bomb at the tar size cap before extraction', async (t) => {
  const tarball = await gzipZeroBytes(TAR_CAP_BYTES + 1);
  const { installSentinelLint, InstallError } = loadInstallForTarball(t, tarball);
  const installDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-install-test-'));
  try {
    await assert.rejects(
      installSentinelLint({ version: TEST_VERSION, installDir }),
      (error) => {
        assert.ok(error instanceof InstallError);
        assert.match(error.message, /decompresses beyond the 268435456 byte tar size cap/);
        return true;
      },
    );
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test('install rejects trailing non-padding garbage after the gzip payload', async (t) => {
  const validGzip = packageTarball();
  const tarball = Buffer.concat([validGzip, Buffer.from([0, 0x1f, 0x8b, 99])]);
  const { installSentinelLint, InstallError } = loadInstallForTarball(t, tarball);
  const installDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-install-test-'));
  try {
    await assert.rejects(
      installSentinelLint({ version: TEST_VERSION, installDir }),
      (error) => {
        assert.ok(error instanceof InstallError);
        assert.match(error.message, /trailing garbage/);
        return true;
      },
    );
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});

test('install accepts zero padding after a complete gzip payload', async (t) => {
  const validGzip = packageTarball();
  const tarball = Buffer.concat([validGzip, Buffer.alloc(16)]);
  const { installSentinelLint } = loadInstallForTarball(t, tarball);
  const installDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sla-install-test-'));
  try {
    const packageRoot = await installSentinelLint({ version: TEST_VERSION, installDir });
    const manifest = JSON.parse(fs.readFileSync(path.join(packageRoot, 'package.json'), 'utf8'));
    assert.equal(manifest.name, 'sentinel-lint');
    assert.equal(manifest.version, TEST_VERSION);
  } finally {
    fs.rmSync(installDir, { recursive: true, force: true });
  }
});
