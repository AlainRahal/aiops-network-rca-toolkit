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
  { key: 'stpTopologyChanges', layer: 'L2_ACCESS', pattern: /topology\s+change|STP|RSTP/i, check: 'Verify STP root bridge priority and BPDU Guard on edge ports' },
  { key: 'lacpSuspensions', layer: 'L2_UPLINK', pattern: /LACP.*suspend|port-channel.*down|lacp.*mismatch/i, check: 'Confirm LACP active/passive mode and speed/duplex parity across peer interfaces' },
  { key: 'crcErrors', layer: 'L1_PHYSICAL', pattern: /\bCRC\b|input\s+errors|fcs\s+error/i, check: 'Inspect fiber polarity, SFP optical RX/TX levels, and replace suspect patch cables' },
  { key: 'linkFlaps', layer: 'L1_L2', pattern: /changed\s+state\s+to\s+down|link\s+down|flapping/i, check: 'Correlate interface flap timestamps with power/PoE draw and upstream peer logs' }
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

  for (const rule of SIGNAL_PATTERNS) {
    const matches = lines.filter((line) => rule.pattern.test(line));
    metrics[rule.key] = matches.length;
    if (matches.length > 0) {
      layers.add(rule.layer);
      observedEvents.push(...matches.slice(0, 3));
      recommendedChecks.push(rule.check);
    }
  }

  return {
    schemaVersion: '1.0',
    platform: metadata.platform || 'Cisco / Aruba',
    siteTier: metadata.siteTier || 'Enterprise Access',
    affectedLayers: [...layers],
    metrics,
    observedEvents,
    recommendedChecks,
    requiresHumanApproval: true
  };
}

/**
 * Validate an enterprise L2/L3 switch cutover checklist before deployment.
 * Returns pass/fail plus missing audit gates (10-point readiness check).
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
