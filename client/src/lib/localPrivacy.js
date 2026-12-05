/**
 * Client-Side ZERO-TRUST Local Privacy & Redaction Engine.
 * Executes purely inside the browser / iOS / Android handset BEFORE any network request.
 * Passwords and OTPs are stripped locally and NEVER transmitted to any cloud endpoint.
 */

const RULES = [
  {
    id: 'OTP',
    label: 'One-Time Passcode (OTP)',
    severity: 'CRITICAL',
    regex: /\b(?:otp|one[- ]?time[- ]?password|verification code|passcode)[\s:#=-]*\d{4,8}\b/gi,
    mask: '[LOCAL_REDACTED_OTP]',
    neverTransmit: true,
  },
  {
    id: 'PASSWORD',
    label: 'Password / PIN',
    severity: 'CRITICAL',
    regex: /\b(?:password|passwd|pwd|pin)[\s:=#-]+[^\s,;]{4,64}/gi,
    mask: '[LOCAL_REDACTED_PASSWORD]',
    neverTransmit: true,
  },
  {
    id: 'API_KEY',
    label: 'API Key / Cloud Secret',
    severity: 'CRITICAL',
    regex: /\b(?:sk-[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{25,}|ghp_[a-zA-Z0-9]{20,}|rzp_(?:live|test)_[a-zA-Z0-9]{10,})\b/g,
    mask: '[LOCAL_REDACTED_API_KEY]',
    neverTransmit: true,
  },
  {
    id: 'CARD',
    label: 'Payment Card Number',
    severity: 'HIGH',
    regex: /\b(?:\d[ -]*?){13,16}\b/g,
    mask: '[LOCAL_REDACTED_CARD]',
    neverTransmit: false,
  },
  {
    id: 'GOV_ID',
    label: 'Gov ID (SSN / Aadhaar / PAN)',
    severity: 'HIGH',
    regex: /\b(?:\d{3}-\d{2}-\d{4}|\d{4}\s\d{4}\s\d{4}|[A-Z]{5}\d{4}[A-Z])\b/g,
    mask: '[LOCAL_REDACTED_GOV_ID]',
    neverTransmit: false,
  },
  {
    id: 'PNR',
    label: 'Boarding Pass / PNR Locator',
    severity: 'MEDIUM',
    regex: /\b(?:pnr|booking ref|record locator|flight|seat)[\s:#=-]*[A-Z0-9]{4,7}\b/gi,
    mask: '[LOCAL_REDACTED_BOARDING_REF]',
    neverTransmit: false,
  },
  {
    id: 'EMAIL',
    label: 'Email Address',
    severity: 'MEDIUM',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    mask: '[LOCAL_REDACTED_EMAIL]',
    neverTransmit: false,
  },
  {
    id: 'PHONE',
    label: 'Phone Number',
    severity: 'MEDIUM',
    regex: /\b(?:\+?\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s-]?)?\d{3}[\s-]?\d{4}\b/g,
    mask: '[LOCAL_REDACTED_PHONE]',
    neverTransmit: false,
  },
];

export function scanAndRedactLocally(rawText = '') {
  const text = String(rawText || '');
  const matches = [];
  let redactedAll = text;
  let transportSafeText = text;

  for (const rule of RULES) {
    const found = text.match(rule.regex);
    if (found && found.length > 0) {
      matches.push({
        id: rule.id,
        label: rule.label,
        severity: rule.severity,
        count: found.length,
        neverTransmit: rule.neverTransmit,
      });
      redactedAll = redactedAll.replace(rule.regex, rule.mask);
      if (rule.neverTransmit) {
        transportSafeText = transportSafeText.replace(rule.regex, rule.mask);
      }
    }
  }

  return {
    hasSensitiveData: matches.length > 0,
    hasBlockedSecrets: matches.some((m) => m.neverTransmit),
    matches,
    redactedAll,
    transportSafeText,
  };
}
