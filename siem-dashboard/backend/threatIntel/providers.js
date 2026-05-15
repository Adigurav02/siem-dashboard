/**
 * providers.js
 * Adapters for external threat intelligence APIs.
 * Each adapter returns a normalised reputation object:
 *
 * {
 *   ip          : string
 *   riskScore   : 0–100   (0 = clean, 100 = definitely malicious)
 *   label       : 'Safe' | 'Suspicious' | 'Malicious'
 *   country     : string   e.g. "United States"
 *   countryCode : string   e.g. "US"
 *   isp         : string
 *   domain      : string | null
 *   usageType   : string | null   e.g. "Data Center/Web Hosting/Transit"
 *   abuseTypes  : string[]        categories reported
 *   totalReports: number
 *   lastReported: string | null   ISO-8601
 *   source      : 'abuseipdb' | 'virustotal' | 'mock'
 *   checkedAt   : string          ISO-8601
 * }
 */

// ─── Helpers ──────────────────────────────────────────────────────────────────

function scoreToLabel(score) {
  if (score >= 75) return 'Malicious';
  if (score >= 25) return 'Suspicious';
  return 'Safe';
}

function isPrivateIp(ip) {
  return (
    ip === 'unknown' ||
    ip.startsWith('10.')      ||
    ip.startsWith('192.168.') ||
    ip.startsWith('172.16.')  ||
    ip.startsWith('172.17.')  ||
    ip.startsWith('172.18.')  ||
    ip.startsWith('172.19.')  ||
    /^172\.(2\d|3[01])\./.test(ip) ||
    ip === '127.0.0.1'        ||
    ip === '::1'              ||
    ip === 'localhost'
  );
}

// ─── AbuseIPDB ────────────────────────────────────────────────────────────────

/**
 * Query AbuseIPDB for IP reputation.
 * Requires ABUSEIPDB_API_KEY in environment.
 * Free tier: 1 000 checks / day.
 * Docs: https://docs.abuseipdb.com/#check-endpoint
 */
export async function checkAbuseIPDB(ip) {
  const apiKey = process.env.ABUSEIPDB_API_KEY;
  if (!apiKey) throw new Error('ABUSEIPDB_API_KEY not set');

  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`;

  const res = await fetch(url, {
    headers: {
      'Key':    apiKey,
      'Accept': 'application/json',
    },
    signal: AbortSignal.timeout(8000),
  });

  if (!res.ok) {
    const body = await res.text();
    throw new Error(`AbuseIPDB ${res.status}: ${body.slice(0, 120)}`);
  }

  const json = await res.json();
  const d    = json.data;

  const riskScore = Math.min(100, Math.round(d.abuseConfidenceScore ?? 0));

  return {
    ip,
    riskScore,
    label:        scoreToLabel(riskScore),
    country:      d.countryName      ?? 'Unknown',
    countryCode:  d.countryCode      ?? '??',
    isp:          d.isp              ?? 'Unknown',
    domain:       d.domain           ?? null,
    usageType:    d.usageType        ?? null,
    abuseTypes:   (d.reports ?? []).flatMap((r) => r.categories ?? []).slice(0, 5),
    totalReports: d.totalReports     ?? 0,
    lastReported: d.lastReportedAt   ?? null,
    source:       'abuseipdb',
    checkedAt:    new Date().toISOString(),
  };
}

// ─── VirusTotal ───────────────────────────────────────────────────────────────

/**
 * Query VirusTotal for IP reputation.
 * Requires VIRUSTOTAL_API_KEY in environment.
 * Free tier: 4 lookups / min, 500 / day.
 * Docs: https://developers.virustotal.com/reference/ip-info
 */
export async function checkVirusTotal(ip) {
  const apiKey = process.env.VIRUSTOTAL_API_KEY;
  if (!apiKey) throw new Error('VIRUSTOTAL_API_KEY not set');

  const url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`;

  const res = await fetch(url, {
    headers: {
      'x-apikey': apiKey,
      'Accept':   'application/json',
    },
    signal: AbortSignal.timeout(8000),
  });

  if (!res.ok) {
    const body = await res.text();
    throw new Error(`VirusTotal ${res.status}: ${body.slice(0, 120)}`);
  }

  const json  = await res.json();
  const attrs = json.data?.attributes ?? {};
  const stats = attrs.last_analysis_stats ?? {};

  const malicious  = stats.malicious  ?? 0;
  const suspicious = stats.suspicious ?? 0;
  const total      = Object.values(stats).reduce((s, v) => s + v, 0) || 1;
  const riskScore  = Math.min(100, Math.round(((malicious * 1.0 + suspicious * 0.5) / total) * 100));

  const country = attrs.country ?? 'Unknown';

  return {
    ip,
    riskScore,
    label:        scoreToLabel(riskScore),
    country,
    countryCode:  country.slice(0, 2).toUpperCase(),
    isp:          attrs.as_owner ?? attrs.network ?? 'Unknown',
    domain:       null,
    usageType:    null,
    abuseTypes:   Object.keys(attrs.last_analysis_results ?? {})
                        .filter((k) => attrs.last_analysis_results[k].category === 'malicious')
                        .slice(0, 5),
    totalReports: malicious + suspicious,
    lastReported: attrs.last_modification_date
                    ? new Date(attrs.last_modification_date * 1000).toISOString()
                    : null,
    source:       'virustotal',
    checkedAt:    new Date().toISOString(),
  };
}

// ─── Mock provider (no API key needed) ───────────────────────────────────────
// Returns deterministic-but-realistic data based on the IP address.
// Used when no API key is configured so the UI always has data to show.

const MOCK_DB = {
  '203.0.113.45':   { riskScore: 92, country: 'Russia',        countryCode: 'RU', isp: 'Selectel',          abuseTypes: ['Hacking', 'Brute-Force'] },
  '91.108.4.200':   { riskScore: 78, country: 'Netherlands',   countryCode: 'NL', isp: 'Telegram',          abuseTypes: ['Spam', 'Port Scan'] },
  '185.220.101.5':  { riskScore: 95, country: 'Germany',       countryCode: 'DE', isp: 'Tor Exit Node',     abuseTypes: ['Hacking', 'SQL Injection', 'Tor'] },
  '77.88.8.8':      { riskScore: 15, country: 'Russia',        countryCode: 'RU', isp: 'Yandex',            abuseTypes: [] },
  '5.188.206.14':   { riskScore: 88, country: 'Russia',        countryCode: 'RU', isp: 'Selectel',          abuseTypes: ['Hacking', 'Brute-Force', 'DDoS'] },
  '114.114.114.114':{ riskScore: 10, country: 'China',         countryCode: 'CN', isp: '114DNS',            abuseTypes: [] },
  '45.33.32.156':   { riskScore: 5,  country: 'United States', countryCode: 'US', isp: 'Linode',            abuseTypes: [] },
  '104.21.14.101':  { riskScore: 3,  country: 'United States', countryCode: 'US', isp: 'Cloudflare',        abuseTypes: [] },
  '198.51.100.22':  { riskScore: 62, country: 'Ukraine',       countryCode: 'UA', isp: 'Hosting Ukraine',   abuseTypes: ['Spam', 'Phishing'] },
  '1.1.1.1':        { riskScore: 2,  country: 'Australia',     countryCode: 'AU', isp: 'Cloudflare',        abuseTypes: [] },
  '8.8.8.8':        { riskScore: 1,  country: 'United States', countryCode: 'US', isp: 'Google',            abuseTypes: [] },
};

export function checkMock(ip) {
  const known = MOCK_DB[ip];
  if (known) {
    return {
      ip,
      ...known,
      label:        scoreToLabel(known.riskScore),
      domain:       null,
      usageType:    null,
      totalReports: known.abuseTypes.length * 3,
      lastReported: known.riskScore > 50 ? new Date(Date.now() - 86400000).toISOString() : null,
      source:       'mock',
      checkedAt:    new Date().toISOString(),
    };
  }

  // Deterministic score for unknown IPs based on last octet
  const lastOctet = parseInt(ip.split('.').pop() ?? '0', 10);
  const riskScore = lastOctet % 100;

  return {
    ip,
    riskScore,
    label:        scoreToLabel(riskScore),
    country:      'Unknown',
    countryCode:  '??',
    isp:          'Unknown ISP',
    domain:       null,
    usageType:    null,
    abuseTypes:   riskScore > 50 ? ['Suspicious Activity'] : [],
    totalReports: riskScore > 50 ? Math.floor(riskScore / 10) : 0,
    lastReported: null,
    source:       'mock',
    checkedAt:    new Date().toISOString(),
  };
}

// ─── Provider selector ────────────────────────────────────────────────────────

/**
 * Check an IP using the best available provider.
 * Priority: AbuseIPDB → VirusTotal → Mock
 */
export async function checkIpReputation(ip) {
  if (isPrivateIp(ip)) {
    return {
      ip,
      riskScore:    0,
      label:        'Safe',
      country:      'Internal',
      countryCode:  '--',
      isp:          'Private Network',
      domain:       null,
      usageType:    'Private',
      abuseTypes:   [],
      totalReports: 0,
      lastReported: null,
      source:       'internal',
      checkedAt:    new Date().toISOString(),
    };
  }

  if (process.env.ABUSEIPDB_API_KEY) {
    return checkAbuseIPDB(ip);
  }

  if (process.env.VIRUSTOTAL_API_KEY) {
    return checkVirusTotal(ip);
  }

  // No API key configured — use mock data so the UI always works
  return checkMock(ip);
}
