/**
 * SentinalX Assistant "X" Browser Content Script (Privacy-First Local Guard)
 * Runs 100% locally in the tab to warn before pasting OTPs, passwords, or PII into untrusted/unapproved AI websites.
 */
(() => {
  const UNAPPROVED_AI = ['chatgpt.com', 'claude.ai', 'deepseek.com', 'free-ai-chat', 'paste-bin'];
  const SECRET_REGEX = /\b(?:otp|passcode|password|sk-[a-zA-Z0-9]{16,}|AKIA[0-9A-Z]{16}|\d{4}\s\d{4}\s\d{4}|[A-Z]{5}\d{4}[A-Z])\b/i;

  function showAssistantBanner(title, detail, level = 'WARN') {
    const existing = document.getElementById('sentinalx-assistant-banner');
    if (existing) existing.remove();

    const banner = document.createElement('div');
    banner.id = 'sentinalx-assistant-banner';
    banner.style.cssText = [
      'position:fixed', 'bottom:18px', 'right:18px', 'z-index:2147483647',
      'max-width:380px', 'padding:14px 16px', 'border-radius:14px',
      'background:#08101E', 'color:#E2E8F0', 'font-family:Inter,system-ui,sans-serif',
      'font-size:12px', 'line-height:1.45', 'box-shadow:0 16px 40px rgba(0,0,0,0.55)',
      `border:1px solid ${level === 'BLOCK' ? '#F43F5E' : '#06B6D4'}`,
    ].join(';');

    banner.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
        <strong style="color:${level === 'BLOCK' ? '#FDA4AF' : '#22D3EE'};font-size:13px;">SentinalX • Assistant "X"</strong>
        <button id="sx-close-btn" style="background:none;border:none;color:#94A3B8;cursor:pointer;font-size:14px;">✕</button>
      </div>
      <div style="font-weight:600;color:#FFFFFF;margin-bottom:4px;">${title}</div>
      <div style="color:#CBD5E1;">${detail}</div>
    `;
    document.body.appendChild(banner);
    banner.querySelector('#sx-close-btn')?.addEventListener('click', () => banner.remove());
    setTimeout(() => banner.remove(), 12000);
  }

  // Detect Shadow AI paste/input of sensitive data locally
  document.addEventListener('paste', (e) => {
    const text = e.clipboardData?.getData('text') || '';
    const host = window.location.hostname.toLowerCase();
    const isUnapprovedAi = UNAPPROVED_AI.some((d) => host.includes(d));

    if (SECRET_REGEX.test(text)) {
      if (isUnapprovedAi) {
        e.preventDefault();
        showAssistantBanner(
          'Blocked Sensitive Paste into Unapproved AI Tool',
          'Assistant "X" detected a secret/OTP/ID locally and stopped the paste to protect your data. Use your approved Enterprise AI workspace or redact first.',
          'BLOCK'
        );
      } else {
        showAssistantBanner(
          'Sensitive Data Detected Locally',
          'Your clipboard appears to contain an OTP, password, API key, or government ID. Verify this website before submitting.',
          'WARN'
        );
      }
    }
  });

  // Detect excessive OAuth consent prompts on screen
  const bodyText = (document.body?.innerText || '').slice(0, 6000);
  if (/mail\.readwrite|send mail as you|read, compose, send, and permanently delete/i.test(bodyText)) {
    showAssistantBanner(
      'Excessive OAuth Mailbox Permission Detected',
      'This consent screen requests persistent read/send access to your email. Decline unless you strictly trust this app, or choose narrower permissions.',
      'WARN'
    );
  }
})();
