/**
 * mitre.js
 * MITRE ATT&CK technique definitions used across the detection engine.
 *
 * Each entry contains:
 *   id          — ATT&CK technique ID (e.g. "T1110")
 *   name        — Official technique name
 *   tactic      — Parent tactic (kill-chain phase)
 *   description — Short description of what the technique involves
 *   url         — Link to the official ATT&CK page
 *   subtechniques — Optional sub-technique IDs that also apply
 */

export const MITRE_TECHNIQUES = {
  // ── Credential Access ──────────────────────────────────────────────────────
  'T1110': {
    id:          'T1110',
    name:        'Brute Force',
    tactic:      'Credential Access',
    description: 'Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.',
    url:         'https://attack.mitre.org/techniques/T1110/',
    subtechniques: ['T1110.001', 'T1110.003', 'T1110.004'],
  },
  'T1110.001': {
    id:          'T1110.001',
    name:        'Brute Force: Password Guessing',
    tactic:      'Credential Access',
    description: 'Adversaries with no prior knowledge of legitimate credentials may guess passwords to attempt access to accounts.',
    url:         'https://attack.mitre.org/techniques/T1110/001/',
  },
  'T1110.003': {
    id:          'T1110.003',
    name:        'Brute Force: Password Spraying',
    tactic:      'Credential Access',
    description: 'Adversaries may use a single or small list of commonly used passwords against many different accounts to attempt to acquire valid account credentials.',
    url:         'https://attack.mitre.org/techniques/T1110/003/',
  },
  'T1110.004': {
    id:          'T1110.004',
    name:        'Brute Force: Credential Stuffing',
    tactic:      'Credential Access',
    description: 'Adversaries may use credentials obtained from breach dumps of unrelated accounts to gain access to target accounts through credential overlap.',
    url:         'https://attack.mitre.org/techniques/T1110/004/',
  },
  'T1078': {
    id:          'T1078',
    name:        'Valid Accounts',
    tactic:      'Defense Evasion / Persistence / Privilege Escalation / Initial Access',
    description: 'Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.',
    url:         'https://attack.mitre.org/techniques/T1078/',
  },

  // ── Discovery ─────────────────────────────────────────────────────────────
  'T1046': {
    id:          'T1046',
    name:        'Network Service Discovery',
    tactic:      'Discovery',
    description: 'Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote exploitation.',
    url:         'https://attack.mitre.org/techniques/T1046/',
  },
  'T1595': {
    id:          'T1595',
    name:        'Active Scanning',
    tactic:      'Reconnaissance',
    description: 'Adversaries may execute active reconnaissance scans to gather information that can be used during targeting.',
    url:         'https://attack.mitre.org/techniques/T1595/',
    subtechniques: ['T1595.001', 'T1595.002'],
  },

  // ── Exfiltration ──────────────────────────────────────────────────────────
  'T1041': {
    id:          'T1041',
    name:        'Exfiltration Over C2 Channel',
    tactic:      'Exfiltration',
    description: 'Adversaries may steal data by exfiltrating it over an existing command and control channel.',
    url:         'https://attack.mitre.org/techniques/T1041/',
  },
  'T1048': {
    id:          'T1048',
    name:        'Exfiltration Over Alternative Protocol',
    tactic:      'Exfiltration',
    description: 'Adversaries may steal data by exfiltrating it over a different protocol than that of the existing command and control channel.',
    url:         'https://attack.mitre.org/techniques/T1048/',
  },

  // ── Injection ─────────────────────────────────────────────────────────────
  'T1190': {
    id:          'T1190',
    name:        'Exploit Public-Facing Application',
    tactic:      'Initial Access',
    description: 'Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network.',
    url:         'https://attack.mitre.org/techniques/T1190/',
  },

  // ── Privilege Escalation ──────────────────────────────────────────────────
  'T1068': {
    id:          'T1068',
    name:        'Exploitation for Privilege Escalation',
    tactic:      'Privilege Escalation',
    description: 'Adversaries may exploit software vulnerabilities in an attempt to elevate privileges.',
    url:         'https://attack.mitre.org/techniques/T1068/',
  },
  'T1548': {
    id:          'T1548',
    name:        'Abuse Elevation Control Mechanism',
    tactic:      'Privilege Escalation / Defense Evasion',
    description: 'Adversaries may circumvent mechanisms designed to control elevated privileges to gain higher-level permissions.',
    url:         'https://attack.mitre.org/techniques/T1548/',
  },

  // ── Lateral Movement ──────────────────────────────────────────────────────
  'T1021': {
    id:          'T1021',
    name:        'Remote Services',
    tactic:      'Lateral Movement',
    description: 'Adversaries may use Valid Accounts to log into a service specifically designed to accept remote connections.',
    url:         'https://attack.mitre.org/techniques/T1021/',
  },
  'T1550': {
    id:          'T1550',
    name:        'Use Alternate Authentication Material',
    tactic:      'Defense Evasion / Lateral Movement',
    description: 'Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, and application access tokens, in order to move laterally within an environment.',
    url:         'https://attack.mitre.org/techniques/T1550/',
  },

  // ── Command and Control ───────────────────────────────────────────────────
  'T1071': {
    id:          'T1071',
    name:        'Application Layer Protocol',
    tactic:      'Command and Control',
    description: 'Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic.',
    url:         'https://attack.mitre.org/techniques/T1071/',
  },
  'T1105': {
    id:          'T1105',
    name:        'Ingress Tool Transfer',
    tactic:      'Command and Control',
    description: 'Adversaries may transfer tools or other files from an external system into a compromised environment.',
    url:         'https://attack.mitre.org/techniques/T1105/',
  },

  // ── Impact ────────────────────────────────────────────────────────────────
  'T1498': {
    id:          'T1498',
    name:        'Network Denial of Service',
    tactic:      'Impact',
    description: 'Adversaries may perform Network Denial of Service (DoS) attacks to degrade or block the availability of targeted resources to users.',
    url:         'https://attack.mitre.org/techniques/T1498/',
    subtechniques: ['T1498.001', 'T1498.002'],
  },
  'T1499': {
    id:          'T1499',
    name:        'Endpoint Denial of Service',
    tactic:      'Impact',
    description: 'Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services to users.',
    url:         'https://attack.mitre.org/techniques/T1499/',
  },

  // ── Execution ─────────────────────────────────────────────────────────────
  'T1059': {
    id:          'T1059',
    name:        'Command and Scripting Interpreter',
    tactic:      'Execution',
    description: 'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.',
    url:         'https://attack.mitre.org/techniques/T1059/',
  },

  // ── Persistence ───────────────────────────────────────────────────────────
  'T1133': {
    id:          'T1133',
    name:        'External Remote Services',
    tactic:      'Persistence / Initial Access',
    description: 'Adversaries may leverage external-facing remote services to initially access and/or persist within a network.',
    url:         'https://attack.mitre.org/techniques/T1133/',
  },
};

/**
 * Look up one or more MITRE technique objects by ID.
 * Returns an array of technique objects (skips unknown IDs).
 *
 * @param {string | string[]} ids  Single ID or array of IDs
 * @returns {object[]}
 */
export function getMitreTechniques(ids) {
  const list = Array.isArray(ids) ? ids : [ids];
  return list
    .map((id) => MITRE_TECHNIQUES[id])
    .filter(Boolean);
}

/**
 * Attach MITRE data to an alert object in-place.
 * Reads `rule.mitre` (array of technique IDs) and resolves them.
 *
 * @param {object} alert  Alert object (mutated in place)
 * @param {object} rule   Detection rule that fired
 */
export function attachMitre(alert, rule) {
  const ids = rule.mitre ?? [];
  if (ids.length === 0) return;
  alert.mitre = getMitreTechniques(ids);
}
