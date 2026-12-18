// Flask serves a dynamic same-origin /config.js with live backend capabilities.
// Static hosting (such as Vercel) uses explicit capability flags below.
// Never silently point a public deployment at a visitor's localhost, and never put secrets here.
(function () {
  const localHost = ['localhost', '127.0.0.1', '::1'].includes(location.hostname);
  const isFile = location.protocol === 'file:';
  const configuredApi = typeof window.NEXGUARD_API === 'string'
    ? window.NEXGUARD_API.trim().replace(/\/$/, '')
    : '';
  const isServedLocal = localHost && location.port === '8000';
  const defaultLocalApi = isServedLocal ? location.origin : ((isFile || localHost) ? 'http://127.0.0.1:8000' : '');
  // Vercel Services sends /api/* to the Flask service on this same origin.
  // Public deployments therefore use same-origin API routes; never guess a
  // developer's localhost from a visitor's browser.
  const sameOriginHostedApi = !localHost && !isFile ? location.origin : '';
  const apiBase = configuredApi || defaultLocalApi || sameOriginHostedApi;
  const hasApi = Boolean(apiBase);
  const isHostedSameOrigin = Boolean(sameOriginHostedApi && apiBase === location.origin);

  window.NEXGUARD_API = apiBase;
  window.NEXGUARD_CAPABILITIES = Object.assign(
    {
      capabilitiesConfirmed: !hasApi,
      mode: isHostedSameOrigin ? 'vercel_hosted' : hasApi ? 'local_backend' : 'static_demo',
      apiConfigured: hasApi,
      fileScan: false,
      apkScan: false,
      urlScan: hasApi,
      qrScan: hasApi,
      qrImageUpload: false,
      accounts: hasApi,
      complaintsSubmit: hasApi,
      complaintsLocalDraft: true,
      support: hasApi,
      feedback: hasApi,
      maxUploadMb: 0,
      qrMaxUploadMb: 0,
      persistence: isHostedSameOrigin ? 'unconfirmed' : hasApi ? 'sqlite_local' : 'none',
    },
    window.NEXGUARD_CAPABILITIES || {}
  );
})();
