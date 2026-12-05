document.getElementById('checkBtn')?.addEventListener('click', async () => {
  const snippet = document.getElementById('snippet').value || '';
  const out = document.getElementById('out');

  const hasOtpOrPwd = /\b(?:otp|password|passwd|verification code|sk-|AKIA)\b/i.test(snippet);
  const hasUrgentPay = /\b(?:wire transfer|urgent payment|gift card|keep this confidential)\b/i.test(snippet);
  const hasExcessiveOAuth = /\b(?:mail\.readwrite|mail\.send|offline_access|full.*access)\b/i.test(snippet);

  const warnings = [];
  if (hasOtpOrPwd) warnings.push('CRITICAL: Sensitive secret/OTP detected locally. Never share OTPs or paste secrets.');
  if (hasUrgentPay) warnings.push('HIGH: Payment diversion / CEO fraud urgency language detected. Verify by known phone number.');
  if (hasExcessiveOAuth) warnings.push('HIGH: Excessive persistent OAuth permission requested. Decline or narrow scope.');

  out.textContent = warnings.length
    ? warnings.join('\n\n')
    : 'No high-risk local patterns detected. Reminder: Absence of warning never guarantees 100% safety — verify unexpected requests independently.';
});
