import test from 'node:test';
import assert from 'node:assert/strict';
import {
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

test('synthesizeRcaPayload extracts structured metrics and enforces human approval', () => {
  const log = [
    '%SPANTREE-5-TOPOTRAP: Topology Change on vlan 20',
    '%EC-5-L3DONTBNDL: Gi1/0/25 LACP suspended due to mismatch',
    '%LINK-3-UPDOWN: Interface Gi1/0/25, changed state to down'
  ].join('\n');

  const payload = synthesizeRcaPayload(log, { platform: 'ArubaOS-CX / Cisco' });
  assert.equal(payload.metrics.stpTopologyChanges, 1);
  assert.equal(payload.metrics.lacpSuspensions, 1);
  assert.equal(payload.metrics.linkFlaps, 1);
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
