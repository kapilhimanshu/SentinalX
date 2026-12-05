import { config } from '../config.js';

// Built-in deterministic IOC database (always active offline/air-gapped)
const KNOWN_MALICIOUS_HASHES = new Map([
  ['275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', { family: 'EICAR-Standard-Anti-Virus-Test-File', severity: 'HIGH' }],
  ['44d88612fea8a8f36de82e1278abb02f', { family: 'EICAR-MD5-Test-Signature', severity: 'HIGH' }],
]);

const KNOWN_MALICIOUS_IPS = new Map([
  ['198.51.100.77', { category: 'Known C2 / Phishing Test IOC (RFC 5737)', severity: 'CRITICAL' }],
  ['203.0.113.66', { category: 'Botnet Scanner / Brute-Force Test IOC', severity: 'HIGH' }],
]);

const HIGH_RISK_TLDS = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.zip', '.mov', '.click', '.work'];
const EXECUTABLE_URL_EXT = /\.(exe|scr|bat|cmd|ps1|vbs|js|msi|hta|iso|dmg|pkg)(\?|$)/i;
const RAW_IP_URL = /^https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|$)/i;
const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

const intelCache = new Map();
const CACHE_TTL_MS = 5 * 60 * 1000;

function getCached(key) {
  const hit = intelCache.get(key);
  if (!hit) return null;
  if (Date.now() - hit.ts > CACHE_TTL_MS) {
    intelCache.delete(key);
    return null;
  }
  return hit.value;
}

function setCached(key, value) {
  intelCache.set(key, { ts: Date.now(), value });
}

function evaluateLocalHeuristics({ url, domain, ip, fileHash }) {
  const findings = [];
  let riskScore = 0;

  if (fileHash) {
    const known = KNOWN_MALICIOUS_HASHES.get(fileHash);
    if (known) {
      riskScore = Math.max(riskScore, 92);
      findings.push({ provider: 'SentinalX-Local-IOC', severity: known.severity, detail: `Matched known signature: ${known.family} (${fileHash.slice(0, 16)}...).` });
    }
  }

  if (ip) {
    const knownIp = KNOWN_MALICIOUS_IPS.get(ip);
    if (knownIp) {
      riskScore = Math.max(riskScore, knownIp.severity === 'CRITICAL' ? 94 : 78);
      findings.push({ provider: 'SentinalX-Local-IOC', severity: knownIp.severity, detail: `Flagged IP ${ip}: ${knownIp.category}.` });
    }
  }

  const targetHostOrUrl = url || (domain ? `https://${domain}` : '');
  if (targetHostOrUrl) {
    try {
      const parsed = new URL(targetHostOrUrl.startsWith('http') ? targetHostOrUrl : `https://${targetHostOrUrl}`);
      const host = parsed.hostname.toLowerCase();

      if (host.startsWith('xn--') || host.includes('.xn--')) {
        riskScore = Math.max(riskScore, 65);
        findings.push({ provider: 'SentinalX-Local-IOC', severity: 'HIGH', detail: `Punycode/IDN homoglyph domain detected (${host}).` });
      }
      if (url && RAW_IP_URL.test(parsed.href)) {
        riskScore = Math.max(riskScore, 55);
        findings.push({ provider: 'SentinalX-Local-IOC', severity: 'HIGH', detail: 'Direct raw IP address URL instead of an authenticated domain.' });
      }
      if (HIGH_RISK_TLDS.some((tld) => host.endsWith(tld))) {
        riskScore = Math.max(riskScore, 35);
        findings.push({ provider: 'SentinalX-Local-IOC', severity: 'MEDIUM', detail: `High-abuse top-level domain (${host.slice(host.lastIndexOf('.'))}).` });
      }
      if (url && EXECUTABLE_URL_EXT.test(parsed.pathname)) {
        riskScore = Math.max(riskScore, 75);
        findings.push({ provider: 'SentinalX-Local-IOC', severity: 'CRITICAL', detail: 'Direct download link to an executable/installer script.' });
      }
      if (/login|signin|verify|account|secure|payroll|wallet/i.test(host) && /[-01]/.test(host)) {
        riskScore = Math.max(riskScore, 60);
        findings.push({ provider: 'SentinalX-Local-IOC', severity: 'HIGH', detail: 'Credential-harvesting keywords or digit lookalikes in hostname.' });
      }
      if (url && parsed.protocol === 'http:') {
        riskScore = Math.max(riskScore, 20);
        findings.push({ provider: 'SentinalX-Local-IOC', severity: 'MEDIUM', detail: 'Unencrypted HTTP transport (no TLS).' });
      }
    } catch {
      findings.push({ provider: 'SentinalX-Local-IOC', severity: 'MEDIUM', detail: 'Malformed or obfuscated URL/domain.' });
      riskScore = Math.max(riskScore, 25);
    }
  }

  return { riskScore: Math.min(100, riskScore), findings };
}

// 1. VirusTotal v3 (URL, Domain, IP, File SHA-256/MD5)
async function queryVirusTotal({ url, domain, ip, fileHash }) {
  const apiKey = config.threatIntel.virusTotalApiKey;
  if (!config.threatIntel.externalEnabled || !apiKey) return null;

  let endpoint = '';
  let label = '';
  if (fileHash) {
    endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(fileHash)}`;
    label = 'file hash';
  } else if (url) {
    const urlId = Buffer.from(url).toString('base64url').replace(/=+$/, '');
    endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;
    label = 'URL';
  } else if (ip) {
    endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;
    label = 'IP';
  } else if (domain) {
    endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`;
    label = 'domain';
  } else {
    return null;
  }

  try {
    const resp = await fetch(endpoint, { headers: { 'x-apikey': apiKey }, signal: AbortSignal.timeout(4500) });
    if (!resp.ok) return null;
    const data = await resp.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    const malicious = Number(stats.malicious || 0);
    const suspicious = Number(stats.suspicious || 0);
    return {
      provider: 'VirusTotal v3',
      malicious: malicious > 0,
      suspicious: suspicious > 0,
      severity: malicious >= 3 ? 'CRITICAL' : malicious > 0 || suspicious > 0 ? 'HIGH' : 'INFO',
      score: malicious >= 3 ? 96 : malicious > 0 ? 82 : suspicious > 0 ? 55 : 0,
      detail: `VirusTotal ${label} scan: ${malicious} malicious, ${suspicious} suspicious, ${stats.harmless || 0} harmless.`,
    };
  } catch {
    return null;
  }
}

// 2. AbuseIPDB v2 (IP Reputation & Abuse Confidence Score)
async function queryAbuseIpDb(ip) {
  const apiKey = config.threatIntel.abuseIpDbApiKey;
  if (!config.threatIntel.externalEnabled || !apiKey || !ip || !IPV4_REGEX.test(ip)) return null;

  try {
    const resp = await fetch(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
      headers: { Key: apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(4500),
    });
    if (!resp.ok) return null;
    const json = await resp.json();
    const d = json?.data || {};
    const conf = Number(d.abuseConfidenceScore || 0);
    return {
      provider: 'AbuseIPDB v2',
      malicious: conf >= 50,
      suspicious: conf >= 20 && conf < 50,
      severity: conf >= 75 ? 'CRITICAL' : conf >= 35 ? 'HIGH' : conf > 0 ? 'MEDIUM' : 'INFO',
      score: conf,
      detail: `AbuseIPDB confidence ${conf}% (${d.totalReports || 0} reports, ISP: ${d.isp || 'unknown'}, Country: ${d.countryCode || 'N/A'}).`,
    };
  } catch {
    return null;
  }
}

// 3. AlienVault OTX (Open Threat Exchange — IPv4, Domain, URL, File Hash)
async function queryAlienVaultOtx({ url, domain, ip, fileHash }) {
  const apiKey = config.threatIntel.otxApiKey;
  if (!config.threatIntel.externalEnabled || !apiKey) return null;

  let endpoint = '';
  if (fileHash) endpoint = `https://otx.alienvault.com/api/v1/indicators/file/${encodeURIComponent(fileHash)}/general`;
  else if (ip && IPV4_REGEX.test(ip)) endpoint = `https://otx.alienvault.com/api/v1/indicators/IPv4/${encodeURIComponent(ip)}/general`;
  else if (domain) endpoint = `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(domain)}/general`;
  else if (url) endpoint = `https://otx.alienvault.com/api/v1/indicators/url/${encodeURIComponent(url)}/general`;
  else return null;

  try {
    const resp = await fetch(endpoint, { headers: { 'X-OTX-API-KEY': apiKey }, signal: AbortSignal.timeout(4500) });
    if (!resp.ok) return null;
    const data = await resp.json();
    const pulseCount = Number(data?.pulse_info?.count || 0);
    const pulseNames = (data?.pulse_info?.pulses || []).slice(0, 3).map((p) => p.name).join(', ');
    return {
      provider: 'AlienVault OTX',
      malicious: pulseCount >= 2,
      suspicious: pulseCount === 1,
      severity: pulseCount >= 5 ? 'CRITICAL' : pulseCount >= 2 ? 'HIGH' : pulseCount === 1 ? 'MEDIUM' : 'INFO',
      score: pulseCount >= 5 ? 92 : pulseCount >= 2 ? 78 : pulseCount === 1 ? 45 : 0,
      detail:
        pulseCount > 0
          ? `Found in ${pulseCount} OTX Threat Pulse(s)${pulseNames ? `: ${pulseNames}` : ''}.`
          : 'No active AlienVault OTX threat pulses found.',
    };
  } catch {
    return null;
  }
}

// 4. MISP (Malware Information Sharing Platform — Private & Community IOC Search)
async function queryMisp(indicator) {
  const baseUrl = config.threatIntel.mispBaseUrl;
  const apiKey = config.threatIntel.mispApiKey;
  if (!config.threatIntel.externalEnabled || !baseUrl || !apiKey || !indicator) return null;

  try {
    const resp = await fetch(`${baseUrl}/attributes/restSearch`, {
      method: 'POST',
      headers: {
        Authorization: apiKey,
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ returnFormat: 'json', value: indicator, enforceWarninglist: true, limit: 10 }),
      signal: AbortSignal.timeout(4500),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const attrs = data?.response?.Attribute || [];
    const hitCount = attrs.length;
    const categories = [...new Set(attrs.map((a) => a.category).filter(Boolean))].slice(0, 3).join(', ');
    return {
      provider: 'MISP Threat Sharing',
      malicious: hitCount > 0,
      severity: hitCount > 0 ? 'CRITICAL' : 'INFO',
      score: hitCount > 0 ? 94 : 0,
      detail:
        hitCount > 0
          ? `Matched ${hitCount} MISP IOC attribute(s) (${categories || 'Threat Event'}).`
          : 'No matching IOC attributes found in connected MISP instance.',
    };
  } catch {
    return null;
  }
}

// 5. URLhaus (abuse.ch Malware URL Feed)
async function queryUrlhaus(url) {
  if (!config.threatIntel.externalEnabled || !url) return null;
  try {
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (config.threatIntel.urlhausAuthKey) headers['Auth-Key'] = config.threatIntel.urlhausAuthKey;
    const resp = await fetch('https://urlhaus-api.abuse.ch/v1/url/', {
      method: 'POST',
      headers,
      body: new URLSearchParams({ url }).toString(),
      signal: AbortSignal.timeout(4000),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    if (data.query_status === 'ok') {
      return {
        provider: 'URLhaus (abuse.ch)',
        malicious: true,
        severity: 'CRITICAL',
        score: 96,
        detail: `Listed in URLhaus malware database: threat=${data.threat || 'malware_download'}, status=${data.url_status}.`,
      };
    }
    return { provider: 'URLhaus (abuse.ch)', malicious: false, severity: 'INFO', score: 0, detail: 'Not listed in URLhaus active feed.' };
  } catch {
    return null;
  }
}

export function getThreatIntelFeedStatus() {
  const ti = config.threatIntel;
  return {
    externalEnabled: ti.externalEnabled,
    feeds: [
      { id: 'local', name: 'SentinalX Local IOC & Heuristic Engine', configured: true, active: true, types: ['URL', 'Domain', 'IP', 'SHA-256/MD5'] },
      { id: 'virustotal', name: 'VirusTotal v3', configured: Boolean(ti.virusTotalApiKey), active: ti.externalEnabled && Boolean(ti.virusTotalApiKey), types: ['URL', 'Domain', 'IP', 'File Hash'] },
      { id: 'abuseipdb', name: 'AbuseIPDB v2', configured: Boolean(ti.abuseIpDbApiKey), active: ti.externalEnabled && Boolean(ti.abuseIpDbApiKey), types: ['IPv4'] },
      { id: 'otx', name: 'AlienVault OTX', configured: Boolean(ti.otxApiKey), active: ti.externalEnabled && Boolean(ti.otxApiKey), types: ['IPv4', 'Domain', 'URL', 'File Hash'] },
      { id: 'misp', name: 'MISP Threat Sharing', configured: Boolean(ti.mispBaseUrl && ti.mispApiKey), active: ti.externalEnabled && Boolean(ti.mispBaseUrl && ti.mispApiKey), types: ['IP', 'Domain', 'URL', 'File Hash'] },
      { id: 'urlhaus', name: 'URLhaus (abuse.ch)', configured: true, active: ti.externalEnabled, types: ['URL'] },
    ],
  };
}

/**
 * Unified Multi-Feed Threat Intelligence Lookup across VirusTotal, AbuseIPDB, AlienVault OTX, MISP, URLhaus & Local IOCs.
 */
export async function lookupThreatIntel({ url = '', domain = '', ip = '', fileHash = '' } = {}) {
  const cleanUrl = String(url || '').trim();
  const cleanHash = String(fileHash || '').trim().toLowerCase();
  let cleanDomain = String(domain || '').trim().toLowerCase();
  let cleanIp = String(ip || '').trim();

  // Auto-extract IP or domain from URL if caller only passed URL
  if (cleanUrl && (!cleanDomain || !cleanIp)) {
    try {
      const host = new URL(cleanUrl.startsWith('http') ? cleanUrl : `https://${cleanUrl}`).hostname;
      if (IPV4_REGEX.test(host) && !cleanIp) cleanIp = host;
      else if (!cleanDomain) cleanDomain = host.toLowerCase();
    } catch {
      // ignore invalid URL
    }
  }

  const cacheKey = `${cleanUrl}|${cleanDomain}|${cleanIp}|${cleanHash}`;
  const cached = getCached(cacheKey);
  if (cached) return { ...cached, cached: true };

  const local = evaluateLocalHeuristics({ url: cleanUrl, domain: cleanDomain, ip: cleanIp, fileHash: cleanHash });
  const findings = [...local.findings];
  const providersChecked = ['SentinalX-Local-IOC'];
  let riskScore = local.riskScore;

  const primaryIndicator = cleanHash || cleanIp || cleanUrl || cleanDomain;
  const externalResults = await Promise.all([
    queryVirusTotal({ url: cleanUrl, domain: cleanDomain, ip: cleanIp, fileHash: cleanHash }),
    queryAbuseIpDb(cleanIp),
    queryAlienVaultOtx({ url: cleanUrl, domain: cleanDomain, ip: cleanIp, fileHash: cleanHash }),
    queryMisp(primaryIndicator),
    queryUrlhaus(cleanUrl),
  ]);

  for (const res of externalResults.filter(Boolean)) {
    providersChecked.push(res.provider);
    riskScore = Math.max(riskScore, Number(res.score || 0));
    findings.push(res);
  }

  const verdict = riskScore >= 75 ? 'MALICIOUS_HIGH_RISK' : riskScore >= 35 ? 'SUSPICIOUS' : 'NO_KNOWN_IOC_MATCH';
  const result = {
    verdict,
    riskScore: Math.min(100, riskScore),
    indicators: { url: cleanUrl || null, domain: cleanDomain || null, ip: cleanIp || null, fileHash: cleanHash || null },
    providersChecked,
    feedStatus: getThreatIntelFeedStatus(),
    findings,
    uncertaintyNote:
      verdict === 'NO_KNOWN_IOC_MATCH'
        ? 'No known IOC matched across active feeds. Absence of a hit never guarantees 100% safety.'
        : 'Threat indicators detected across active Threat Intelligence feeds.',
    checkedAt: new Date().toISOString(),
  };

  setCached(cacheKey, result);
  return result;
}
