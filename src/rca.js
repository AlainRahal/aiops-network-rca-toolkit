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
 * Parse Cisco IOS-XE / ArubaOS-CX configuration text into global directives and indented/delimited blocks.
 * Ignores comment lines (`!` / `#`) so historical notes never trigger false positives.
 * @param {string} configText
 * @returns {{ globalLines: string[], blocks: Array<{ header: string, type: string, lines: string[] }> }}
 */
export function parseConfigBlocks(configText) {
  const rawLines = String(configText).split(/\r?\n/);
  const globalLines = [];
  const blocks = [];
  let current = null;

  for (const raw of rawLines) {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('#')) {
      if (trimmed === '!' && current) {
        blocks.push(current);
        current = null;
      }
      continue;
    }

    const isIndented = /^\s+/.test(raw);
    if (isIndented && current) {
      current.lines.push(trimmed);
      continue;
    }

    if (current) {
      blocks.push(current);
      current = null;
    }

    if (/^(interface|line\s+vty|router\s+(?:ospf|bgp)|vlan\s+\d+)\b/i.test(trimmed)) {
      const type = trimmed.split(/\s+/)[0].toLowerCase();
      current = { header: trimmed, type, lines: [] };
    } else {
      globalLines.push(trimmed);
    }
  }

  if (current) {
    blocks.push(current);
  }

  return { globalLines, blocks };
}

/**
 * Audit Cisco IOS-XE / ArubaOS-CX switch configuration text using hierarchical block parsing.
 * Distinguishes comments, shutdown ports, trunk uplinks, and active access ports to avoid false positives.
 * @param {string} configText
 * @returns {{ score: number, maxScore: number, compliant: boolean, parsedSummary: { interfaces: number, vtyLines: number }, findings: Array<{ control: string, severity: string, scope: string, message: string }> }}
 */
export function auditDeviceConfig(configText) {
  if (typeof configText !== 'string' || configText.trim().length === 0) {
    throw new Error('Switch configuration text is required.');
  }

  const { globalLines, blocks } = parseConfigBlocks(configText);
  const findings = [];
  let score = 100;

  const hasGlobal = (re) => globalLines.some((line) => re.test(line));
  const vtyBlocks = blocks.filter((b) => b.type === 'line');
  const interfaceBlocks = blocks.filter((b) => b.type === 'interface');

  // 1. VTY Management Transport (per-block rather than flat file regex)
  if (hasGlobal(/\btelnet-server\b/i)) {
    score -= 25;
    findings.push({ control: 'MGMT_TRANSPORT', severity: 'CRITICAL', scope: 'global', message: 'Global telnet-server enabled; disable cleartext management.' });
  }
  for (const vty of vtyBlocks) {
    const transportLine = vty.lines.find((l) => /^transport\s+input\b/i.test(l));
    if (transportLine && /\btelnet\b/i.test(transportLine)) {
      score -= 25;
      findings.push({ control: 'MGMT_TRANSPORT', severity: 'CRITICAL', scope: vty.header, message: `Cleartext Telnet permitted on ${vty.header}; enforce SSHv2 only.` });
    } else if (!transportLine || !/\bssh\b/i.test(transportLine)) {
      score -= 15;
      findings.push({ control: 'MGMT_TRANSPORT', severity: 'HIGH', scope: vty.header, message: `Explicit 'transport input ssh' missing on ${vty.header}.` });
    }
  }

  // 2. HTTP Management Server
  const httpOn = hasGlobal(/^ip\s+http\s+server\b/i);
  const httpOff = hasGlobal(/^no\s+ip\s+http\s+server\b/i);
  if (httpOn && !httpOff) {
    score -= 15;
    findings.push({ control: 'HTTP_SERVER', severity: 'HIGH', scope: 'global', message: 'Unencrypted HTTP management server active; disable or restrict to HTTPS.' });
  }

  // 3. Explicit SSHv2 Enforcement
  if (!hasGlobal(/^ip\s+ssh\s+version\s+2\b|^ssh\s+server\s+vrf\b/i)) {
    score -= 20;
    findings.push({ control: 'SSH_VERSION', severity: 'HIGH', scope: 'global', message: 'Explicit SSHv2 enforcement missing.' });
  }

  // 4. SNMPv1/v2c Default Communities
  const weakSnmp = globalLines.find((l) => /^snmp-server\s+community\s+(public|private)\b/i.test(l));
  if (weakSnmp) {
    score -= 20;
    findings.push({ control: 'SNMP_AUTH', severity: 'CRITICAL', scope: 'global', message: 'Default SNMPv1/v2c community string detected; migrate to SNMPv3 authPriv.' });
  }

  // 5. STP BPDU Guard (context-aware: active access ports only, never trunk uplinks or shutdown ports)
  const globalBpduDefault = hasGlobal(/^spanning-tree\s+portfast\s+bpduguard\s+default\b/i);
  if (!globalBpduDefault) {
    const unprotectedAccess = interfaceBlocks.filter((iface) => {
      const isShutdown = iface.lines.some((l) => /^shutdown\b/i.test(l));
      const isAccess = iface.lines.some((l) => /^switchport\s+mode\s+access\b/i.test(l));
      const hasBpduGuard = iface.lines.some((l) => /bpdu-?guard\s+enable/i.test(l));
      return !isShutdown && isAccess && !hasBpduGuard;
    });

    if (unprotectedAccess.length > 0) {
      score -= 10;
      findings.push({
        control: 'STP_HARDENING',
        severity: 'MEDIUM',
        scope: unprotectedAccess.map((i) => i.header).join(', '),
        message: `Access port(s) missing BPDU Guard without global default: ${unprotectedAccess.map((i) => i.header).join(', ')}.`
      });
    } else if (interfaceBlocks.length === 0 && !hasGlobal(/bpdu-?guard/i)) {
      score -= 10;
      findings.push({ control: 'STP_HARDENING', severity: 'MEDIUM', scope: 'global', message: 'Edge BPDU Guard policy missing.' });
    }
  }

  // 6. Encrypted Credential Storage
  if (!hasGlobal(/^service\s+password-encryption\b|^enable\s+secret\b|ciphertext/i)) {
    score -= 10;
    findings.push({ control: 'SECRET_STORAGE', severity: 'MEDIUM', scope: 'global', message: 'Encrypted credential storage directive missing.' });
  }

  score = Math.max(0, score);
  return {
    score,
    maxScore: 100,
    compliant: findings.filter((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH').length === 0,
    parsedSummary: {
      interfaces: interfaceBlocks.length,
      vtyLines: vtyBlocks.length
    },
    findings
  };
}
