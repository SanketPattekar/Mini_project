export interface QrClassification {
  content_type: string;
  is_url: boolean;
  label: string;
  safe_display: string;
}

const WIFI_RE = /^WIFI:/i;
const MAILTO_RE = /^mailto:/i;
const TEL_RE = /^tel:/i;
const SMS_RE = /^smsto?:|^sms:/i;
const VCARD_RE = /^BEGIN:VCARD/i;
const BARE_DOMAIN_RE = /^[A-Za-z0-9.-]+\.[A-Za-z]{2,63}(?::\d+)?(?:\/[^\s]*)?$/;

export function classifyQrContent(content: string): QrClassification {
  const text = (content || '').trim();
  if (!text) {
    return {
      content_type: 'empty',
      is_url: false,
      label: 'Empty QR content',
      safe_display: '',
    };
  }
  if (WIFI_RE.test(text)) {
    return {
      content_type: 'wifi',
      is_url: false,
      label: 'Wi-Fi network configuration',
      safe_display: text,
    };
  }
  if (MAILTO_RE.test(text)) {
    return {
      content_type: 'mailto',
      is_url: false,
      label: 'Email address action (mailto)',
      safe_display: text,
    };
  }
  if (TEL_RE.test(text)) {
    return {
      content_type: 'tel',
      is_url: false,
      label: 'Phone number action (tel)',
      safe_display: text,
    };
  }
  if (SMS_RE.test(text)) {
    return {
      content_type: 'sms',
      is_url: false,
      label: 'SMS message action',
      safe_display: text,
    };
  }
  if (VCARD_RE.test(text)) {
    return {
      content_type: 'vcard',
      is_url: false,
      label: 'Contact card (vCard)',
      safe_display: text,
    };
  }

  try {
    const parsed = new URL(text);
    const scheme = parsed.protocol.replace(/:$/, '').toLowerCase();
    if ((scheme === 'http' || scheme === 'https') && parsed.host) {
      return {
        content_type: 'url',
        is_url: true,
        label: 'Website URL',
        safe_display: text,
      };
    }
    if (scheme && scheme !== 'http' && scheme !== 'https') {
      return {
        content_type: 'other',
        is_url: false,
        label: `Non-web URI scheme (${scheme}:)`,
        safe_display: text,
      };
    }
  } catch {
    // Check bare domain below
  }

  if (
    (!text.includes(' ') && text.includes('.') && !text.startsWith('.') && text.includes('/')) ||
    (!text.includes(' ') && BARE_DOMAIN_RE.test(text))
  ) {
    return {
      content_type: 'url',
      is_url: true,
      label: 'Website URL',
      safe_display: 'https://' + text,
    };
  }

  return {
    content_type: 'text',
    is_url: false,
    label: 'Plain text',
    safe_display: text,
  };
}
