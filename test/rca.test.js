import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditDeviceConfig,
  parseConfigBlocks,
  sanitizeNetworkLog,
  synthesizeRcaPayload,
  validateCutoverChecklist
} from '../src/rca.js';

test('sanitizeNetworkLog redacts IPv4, MACs, SNMP communities, and secrets', () => {
  const raw = [
    'snmp-server community MyProdString RO',
    'username admin secret SuperSecret99!',
    'Interface Gi1/0/24 peer 10.24.8.12 mac 00:1a:2b:3c:4d:5e link down'
  ].join('\n');

  const cleaned = sanitizeNetworkLog(raw);
  assert.doesNotMatch(cleaned, /MyProdString|SuperSecret99|10\.24\.8\.12|00:1a:2b:3c:4d:5e/);
  assert.match(cleaned, /\[REDACTED_SNMP\]/);
  assert.match(cleaned, /\[REDACTED_SECRET\]/);
  assert.match(cleaned, /\[REDACTED_IP\]/);
  assert.match(cleaned, /\[REDACTED_MAC\]/);
});

test('synthesizeRcaPayload extracts structured metrics, priority scoring, and human approval gate', () => {
  const log = [
    '%SPANTREE-5-TOPOTRAP: Topology Change on vlan 20',
    '%EC-5-L3DONTBNDL: Gi1/0/25 LACP suspended due to mismatch',
    '%LINK-3-UPDOWN: Interface Gi1/0/25, changed state to down'
  ].join('\n');

  const payload = synthesizeRcaPayload(log, { platform: 'ArubaOS-CX / Cisco' });
  assert.equal(payload.schemaVersion, '2.0');
  assert.equal(payload.metrics.stpTopologyChanges, 1);
  assert.equal(payload.metrics.lacpSuspensions, 1);
  assert.equal(payload.metrics.linkFlaps, 1);
  assert.equal(payload.priority, 'P1');
  assert.equal(payload.requiresHumanApproval, true);
  assert.ok(payload.recommendedChecks.length >= 3);
});

test('validateCutoverChecklist requires 10/10 verification gates before deployment', () => {
  const complete = {
    baselineConfigExported: true,
    opticalAndPoeVerified: true,
    nativeVlanParity: true,
    allowedVlansVerified: true,
    stpRootPriorityChecked: true,
    bpduGuardEnabledOnEdge: true,
    lacpModeMatched: true,
    managementReachabilityTested: true,
    dhcpRelayVerified: true,
    rollbackTriggerDocumented: true
  };
  assert.deepEqual(validateCutoverChecklist(complete), {
    score: 10,
    maxScore: 10,
    readyForCutover: true,
    missingChecks: []
  });

  const partial = { ...complete, rollbackTriggerDocumented: false };
  const result = validateCutoverChecklist(partial);
  assert.equal(result.readyForCutover, false);
  assert.deepEqual(result.missingChecks, ['rollbackTriggerDocumented']);
});

test('auditDeviceConfig distinguishes hardened switch configs from insecure cleartext configs', () => {
  const hardened = [
    'service password-encryption',
    'ip ssh version 2',
    'no ip http server',
    'spanning-tree portfast bpduguard default',
    'line vty 0 4',
    ' transport input ssh'
  ].join('\n');
  const pass = auditDeviceConfig(hardened);
  assert.equal(pass.score, 100);
  assert.equal(pass.compliant, true);

  const weak = [
    'ip http server',
    'snmp-server community public RO',
    'line vty 0 4',
    ' transport input telnet ssh'
  ].join('\n');
  const fail = auditDeviceConfig(weak);
  assert.equal(fail.compliant, false);
  assert.ok(fail.score < 50);
  assert.ok(fail.findings.some((f) => f.control === 'MGMT_TRANSPORT'));
  assert.ok(fail.findings.some((f) => f.control === 'SNMP_AUTH'));
});

test('parseConfigBlocks & auditDeviceConfig prevent false positives on comments, shutdown ports, and trunk uplinks', () => {
  const cfg = [
    '! Legacy note: transport input telnet was removed in 2024',
    'service password-encryption',
    'ip ssh version 2',
    'no ip http server',
    'interface GigabitEthernet1/0/1',
    ' switchport mode trunk',
    '!',
    'interface GigabitEthernet1/0/2',
    ' switchport mode access',
    ' shutdown',
    '!',
    'line vty 0 4',
    ' transport input ssh'
  ].join('\n');

  const parsed = parseConfigBlocks(cfg);
  assert.equal(parsed.blocks.length, 3);

  const audit = auditDeviceConfig(cfg);
  assert.equal(audit.score, 100);
  assert.equal(audit.compliant, true);
  assert.deepEqual(audit.parsedSummary, { interfaces: 2, vtyLines: 1 });
});

test('auditDeviceConfig flags active access ports lacking BPDU Guard with exact interface scope', () => {
  const cfg = [
    'service password-encryption',
    'ip ssh version 2',
    'no ip http server',
    'interface GigabitEthernet1/0/10',
    ' switchport mode access',
    '!',
    'line vty 0 4',
    ' transport input ssh'
  ].join('\n');

  const audit = auditDeviceConfig(cfg);
  assert.equal(audit.score, 90);
  const stp = audit.findings.find((f) => f.control === 'STP_HARDENING');
  assert.ok(stp);
  assert.match(stp.scope, /GigabitEthernet1\/0\/10/);
});


test('auditDeviceConfig handles hash comments, global telnet-server, and empty input rejection', () => {
  assert.throws(() => auditDeviceConfig('   '), /required/);

  const globalTelnet = [
    '# Header comment with ip http server ignored',
    'service password-encryption',
    'ip ssh version 2',
    'no ip http server',
    'telnet-server'
  ].join('\n');

  const res = auditDeviceConfig(globalTelnet);
  assert.equal(res.compliant, false);
  assert.ok(res.findings.some((f) => f.control === 'MGMT_TRANSPORT' && f.scope === 'global'));
});
