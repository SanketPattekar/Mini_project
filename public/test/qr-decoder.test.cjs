const test = require('node:test');
const assert = require('node:assert/strict');
const { decodeQr } = require('../qr-decoder.js');
const bundledJsQR = require('../vendor/jsQR.js');
const qrMatrix = require('./qr-matrix.json');

const image = { width: 8, height: 8, data: new Uint8ClampedArray(8 * 8 * 4) };

test('uses the native detector when it returns one QR payload', async () => {
  const result = await decodeQr(image, {
    BarcodeDetectorImpl: class {
      async detect() { return [{ rawValue: 'https://example.test/path' }]; }
    },
    jsQRImpl: () => { throw new Error('fallback should not run'); }
  });

  assert.deepEqual(result, {
    ok: true,
    content: 'https://example.test/path',
    decodeSource: 'barcode_detector'
  });
});

test('falls back to jsQR when the native detector fails', async () => {
  const result = await decodeQr(image, {
    BarcodeDetectorImpl: class { async detect() { throw new Error('unsupported'); } },
    jsQRImpl: () => ({ data: 'plain QR text' })
  });

  assert.deepEqual(result, { ok: true, content: 'plain QR text', decodeSource: 'jsqr' });
});

test('bundled jsQR decodes a real QR image matrix without a native browser API', async () => {
  const scale = 4;
  const width = qrMatrix.length * scale;
  const data = new Uint8ClampedArray(width * width * 4);
  for (let y = 0; y < width; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const dark = qrMatrix[Math.floor(y / scale)][Math.floor(x / scale)];
      const offset = (y * width + x) * 4;
      const shade = dark ? 0 : 255;
      data[offset] = shade;
      data[offset + 1] = shade;
      data[offset + 2] = shade;
      data[offset + 3] = 255;
    }
  }

  const result = await decodeQr({ width, height: width, data }, { jsQRImpl: bundledJsQR });
  assert.deepEqual(result, {
    ok: true,
    content: 'https://example.test/nexguard',
    decodeSource: 'jsqr'
  });
});

test('reports no code when neither decoder finds a QR', async () => {
  const result = await decodeQr(image, {
    BarcodeDetectorImpl: class { async detect() { return []; } },
    jsQRImpl: () => null
  });

  assert.deepEqual(result, { ok: false, error: 'NO_CODE' });
});

test('rejects frames containing multiple QR codes', async () => {
  let fallbackCalled = false;
  const result = await decodeQr(image, {
    BarcodeDetectorImpl: class {
      async detect() { return [{ rawValue: 'one' }, { rawValue: 'two' }]; }
    },
    jsQRImpl: () => { fallbackCalled = true; return { data: 'one' }; }
  });

  assert.deepEqual(result, { ok: false, error: 'MULTIPLE_CODES' });
  assert.equal(fallbackCalled, false);
});

test('rejects oversized images before invoking a decoder', async () => {
  let detectorCalled = false;
  const result = await decodeQr({ width: 5000, height: 5000 }, {
    BarcodeDetectorImpl: class { async detect() { detectorCalled = true; return []; } },
    jsQRImpl: () => null
  });

  assert.deepEqual(result, { ok: false, error: 'IMAGE_TOO_LARGE' });
  assert.equal(detectorCalled, false);
});

test('reports decoder unavailable without throwing', async () => {
  const result = await decodeQr(image, {});
  assert.deepEqual(result, { ok: false, error: 'DECODER_UNAVAILABLE' });
});
