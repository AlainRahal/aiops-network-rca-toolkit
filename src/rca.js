const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const MAC_REGEX = /\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b/g;
const SNMP_REGEX = /(snmp-server\s+community\s+)(\S+)/gi;
const SECRET_LINE_REGEX = /\b(password|secret|key|token)\s*(?:[=:]|\s)\s*(\S+)/gi;

/**
 * Redact sensitive IPs, MACs, SNMP communities, and inline credentials before LLM/AIOps ingestion.
 * @param {string} rawLog
 * @returns {string}
 */
export function sanitizeNetworkLog(rawLog) {
  if (typeof rawLog !== 'string') {
    throw new TypeError('Log input must be a string.');
  }

  return rawLog
    .replace(SNMP_REGEX, '$1[REDACTED_SNMP]')
    .replace(SECRET_LINE_REGEX, '$1 [REDACTED_SECRET]')
    .replace(MAC_REGEX, '[REDACTED_MAC]')
    .replace(IPV4_REGEX, '[REDACTED_IP]');
}

const SIGNAL_PATTERNS = [
  { key: 'stpTopologyChanges', layer: 'L2_ACCESS', severityWeight: 3, pattern: /topology\s+change|STP|RSTP/i, check: 'Verify STP root bridge priority and BPDU Guard on edge ports' },
  { key: 'lacpSuspensions', layer: 'L2_UPLINK', severityWeight: 4, pattern: /LACP.*suspend|port-channel.*down|lacp.*mismatch/i, check: 'Confirm LACP active/passive mode and speed/duplex parity across peer interfaces' },
  { key: 'crcErrors', layer: 'L1_PHYSICAL', severityWeight: 3, pattern: /\bCRC\b|input\s+errors|fcs\s+error/i, check: 'Inspect fiber polarity, SFP optical RX/TX levels, and replace suspect patch cables' },
  { key: 'linkFlaps', layer: 'L1_L2', severityWeight: 2, pattern: /changed\s+state\s+to\s+down|link\s+down|flapping/i, check: 'Correlate interface flap timestamps with power/PoE draw and upstream peer logs' }
];

/**
 * Convert sanitized field/switch logs into a structured JSON Root Cause Analysis (RCA) payload.
 * @param {string} rawLog
 * @param {{ platform?: string, siteTier?: string }} [metadata]
 * @returns {object}
 */
export function synthesizeRcaPayload(rawLog, metadata = {}) {
  const sanitized = sanitizeNetworkLog(rawLog);
  const lines = sanitized.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);

  const metrics = {};
  const observedEvents = [];
  const recommendedChecks = [];
  const layers = new Set();
  let severityScore = 0;

  for (const rule of SIGNAL_PATTERNS) {
    const matches = lines.filter((line) => rule.pattern.test(line));
    metrics[rule.key] = matches.length;
    if (matches.length > 0) {
      severityScore += rule.severityWeight * Math.min(matches.length, 3);
      layers.add(rule.layer);
      observedEvents.push(...matches.slice(0, 3));
      recommendedChecks.push(rule.check);
    }
  }

  const priority = severityScore >= 8 ? 'P1' : severityScore >= 4 ? 'P2' : 'P3';

  return {
    schemaVersion: '2.0',
    platform: metadata.platform || 'Cisco / Aruba',
    siteTier: metadata.siteTier || 'Enterprise Access',
    priority,
    severityScore,
    affectedLayers: [...layers],
    metrics,
    observedEvents,
    recommendedChecks,
    requiresHumanApproval: true
  };
}

/**
 * Validate an enterprise L2/L3 switch cutover checklist before deployment.
 * @param {Record<string, boolean>} checklist
 * @returns {{ score: number, maxScore: number, readyForCutover: boolean, missingChecks: string[] }}
 */
export function validateCutoverChecklist(checklist) {
  const requiredGates = [
    'baselineConfigExported',
    'opticalAndPoeVerified',
    'nativeVlanParity',
    'allowedVlansVerified',
    'stpRootPriorityChecked',
    'bpduGuardEnabledOnEdge',
    'lacpModeMatched',
    'managementReachabilityTested',
    'dhcpRelayVerified',
    'rollbackTriggerDocumented'
  ];

  const missingChecks = requiredGates.filter((gate) => checklist?.[gate] !== true);
  const score = requiredGates.length - missingChecks.length;

  return {
    score,
    maxScore: requiredGates.length,
    readyForCutover: missingChecks.length === 0,
    missingChecks
  };
}

/**
 * Audit Cisco IOS-XE / ArubaOS-CX switch configuration text for security hardening posture.
 * Checks SSHv2, cleartext Telnet/HTTP servers, weak SNMP communities, BPDU guard, and password encryption.
 * @param {string} configText
 * @returns {{ score: number, maxScore: number, compliant: boolean, findings: Array<{ control: string, severity: string, message: string }> }}
 */
export function auditDeviceConfig(configText) {
  if (typeof configText !== 'string' || configText.trim().length === 0) {
    throw new Error('Switch configuration text is required.');
  }

  const findings = [];
  let score = 100;

  if (/transport\s+input\s+.*\btelnet\b/i.test(configText) || /\btelnet-server\b/i.test(configText)) {
    score -= 25;
    findings.push({ control: 'MGMT_TRANSPORT', severity: 'CRITICAL', message: 'Cleartext Telnet management enabled; enforce SSHv2 only.' });
  }
  if (/^\s*ip\s+http\s+server\b/im.test(configText) && !/^\s*no\s+ip\s+http\s+server\b/im.test(configText)) {
    score -= 15;
    findings.push({ control: 'HTTP_SERVER', severity: 'HIGH', message: 'Unencrypted HTTP management server active; restrict to HTTPS or disable.' });
  }
  if (!/ip\s+ssh\s+version\s+2|ssh\s+server\s+vrf/i.test(configText)) {
    score -= 20;
    findings.push({ control: 'SSH_VERSION', severity: 'HIGH', message: 'Explicit SSHv2 enforcement missing.' });
  }
  if (/snmp-server\s+community\s+(public|private)\b/i.test(configText)) {
    score -= 20;
    findings.push({ control: 'SNMP_AUTH', severity: 'CRITICAL', message: 'Default SNMPv1/v2c community string detected; migrate to SNMPv3 authPriv.' });
  }
  if (!/bpdu-?guard/i.test(configText)) {
    score -= 10;
    findings.push({ control: 'STP_HARDENING', severity: 'MEDIUM', message: 'Edge BPDU Guard policy missing.' });
  }
  if (!/service\s+password-encryption|enable\s+secret|ciphertext/i.test(configText)) {
    score -= 10;
    findings.push({ control: 'SECRET_STORAGE', severity: 'MEDIUM', message: 'Encrypted credential storage directive missing.' });
  }

  score = Math.max(0, score);
  return {
    score,
    maxScore: 100,
    compliant: findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length === 0,
    findings
  };
}
