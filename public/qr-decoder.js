(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.NexGuardQrDecoder = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const DEFAULT_MAX_PIXELS = 16_000_000;

  function dimensionsOf(source) {
    return {
      width: Number(source?.videoWidth || source?.naturalWidth || source?.width || 0),
      height: Number(source?.videoHeight || source?.naturalHeight || source?.height || 0)
    };
  }

  function toImageData(source, width, height, canvasFactory) {
    if (source?.data && source.data.length >= width * height * 4) return source;
    let canvas;
    if (typeof canvasFactory === 'function') canvas = canvasFactory(width, height);
    else if (typeof document !== 'undefined') canvas = document.createElement('canvas');
    else return null;
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    if (!context) return null;
    context.drawImage(source, 0, 0, width, height);
    return context.getImageData(0, 0, width, height);
  }

  async function decodeQr(source, options = {}) {
    const BarcodeDetectorImpl = options.BarcodeDetectorImpl || globalThis.BarcodeDetector;
    const jsQRImpl = options.jsQRImpl || globalThis.jsQR;
    const maxPixels = Number.isSafeInteger(options.maxPixels) && options.maxPixels > 0
      ? options.maxPixels : DEFAULT_MAX_PIXELS;
    const { width, height } = dimensionsOf(source);
    if (!source || !width || !height) return { ok: false, error: 'IMAGE_UNREADABLE' };
    if (width * height > maxPixels) return { ok: false, error: 'IMAGE_TOO_LARGE' };

    let nativeCompleted = false;
    if (typeof BarcodeDetectorImpl === 'function') {
      try {
        const detector = new BarcodeDetectorImpl({ formats: ['qr_code'] });
        const codes = await detector.detect(source);
        nativeCompleted = true;
        if (Array.isArray(codes) && codes.length > 1) return { ok: false, error: 'MULTIPLE_CODES' };
        const content = Array.isArray(codes) && typeof codes[0]?.rawValue === 'string'
          ? codes[0].rawValue : '';
        if (content) return { ok: true, content, decodeSource: 'barcode_detector' };
      } catch { /* The local jsQR fallback handles unsupported native decoding. */ }
    }

    if (typeof jsQRImpl !== 'function') {
      return { ok: false, error: nativeCompleted ? 'NO_CODE' : 'DECODER_UNAVAILABLE' };
    }
    try {
      const imageData = toImageData(source, width, height, options.canvasFactory);
      if (!imageData?.data) return { ok: false, error: 'IMAGE_UNREADABLE' };
      const found = jsQRImpl(imageData.data, width, height, { inversionAttempts: 'attemptBoth' });
      return typeof found?.data === 'string' && found.data
        ? { ok: true, content: found.data, decodeSource: 'jsqr' }
        : { ok: false, error: 'NO_CODE' };
    } catch {
      return { ok: false, error: 'IMAGE_UNREADABLE' };
    }
  }

  return { decodeQr, DEFAULT_MAX_PIXELS };
});
