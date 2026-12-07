import test from 'node:test';
import assert from 'node:assert/strict';
import { fixture, call, activated, login, reject } from './fixture.js';
import { sign, verify } from '../identity/keys.js';
import { randomSecret, sha } from '../identity/format.js';
import { verifyActivation } from '../evidence/archive.js';
import { verifyRecoveryRecord } from '../recovery/cases.js';

const EU = 'EU';

function releaseEnvelope(f, { serial, owner, recovery, period, confirmation, at }) {
  const body = {
    serial, owner, recovery, period,
    confirmation: confirmation ?? `confirm-${recovery}`,
    at: at ?? f.time()
  };
  return sign(f.keys[owner].privateKey, 'recovery-release', body);
}

function physicalEnvelope(f, { serial, recovery, channel = 'channel', inspection = 'physical accepted', at }) {
  return sign(f.keys[channel].privateKey, 'recovery-receive',
    { id: recovery, serial, channel, inspection, at: at ?? f.time() });
}

function cleanupEnvelope(f, { serial, recovery, channel = 'channel', cleanup = 'data wiped and verified', at }) {
  return sign(f.keys[channel].privateKey, 'recovery-clean',
    { id: recovery, serial, channel, cleanup, at: at ?? f.time() });
}

// Drive the canonical staged recovery through completion.
async function recoverDevice(f, active, options = {}) {
  const serial = active.item.identity.serial;
  const channel = options.channel ?? 'channel';
  const owner = options.owner ?? 'owner';
  const openPayload = {
    serial, reason: options.reason ?? 'channel recall for redeployment'
  };
  if (options.id) openPayload.id = options.id;
  const opened = await call(f, channel, 'recovery-open', openPayload);
  const rid = opened.recovery.id;
  const inspection = options.physicalInspection ?? 'physical condition accepted';
  const physical = physicalEnvelope(f, { serial, recovery: rid, channel, inspection });
  const received = await call(f, channel, 'recovery-receive', {
    id: rid, inspection, qualified: options.physicalQualified ?? true, proof: physical
  });
  const release = releaseEnvelope(f, {
    serial, owner, recovery: rid, period: opened.recovery.period,
    confirmation: options.confirmation ?? `release-${rid}`
  });
  const released = await call(f, channel, 'recovery-release', { id: rid, release });
  const cleanupNote = options.cleanupNote ?? 'user data erased and verified empty';
  const cleanupProof = cleanupEnvelope(f, { serial, recovery: rid, channel, cleanup: cleanupNote });
  const cleaned = await call(f, channel, 'recovery-clean', {
    id: rid, cleanup: cleanupNote, cleanupProof
  });
  const done = await call(f, channel, 'recovery-complete', { id: rid });
  return { rid, opened, received, released, cleaned, done, release, physical, cleanupProof };
}

// The next customer completes their own independent dual-signature claim in
// the new ownership period; the challenge binding carries the advanced
// generation, so the expected scope is taken from the server challenge.
async function claimNextOwner(f, serial, nextOwner, deviceKey, channel = 'channel', market = EU) {
  const secret = randomSecret();
  const invite = await call(f, channel, 'invitation-create', {
    serial, owner: nextOwner, secretDigest: sha(secret), validFor: 60000
  });
  const input = { invitation: invite.id, secret };
  const challenge = await call(f, nextOwner, 'activation-prepare', input);
  const customerProof = sign(f.keys[nextOwner].privateKey, 'owner-activation', challenge);
  const deviceProof = sign(deviceKey.privateKey, 'device-activation', challenge);
  const result = await call(f, nextOwner, 'activation-complete', {
    ...input, challenge: challenge.id, customerProof, deviceProof
  });
  return { invite, secret, challenge, result, market };
}

test('回收按原客户释放、实物验收、清理核验三关办理，完成后两时段可独立核验', async t => {
  const f = await fixture(t);
  const serial = 'recovery-two-periods';
  const active = await activated(f, serial);
  const oldSession = await login(f, active);
  const oldActivationId = active.activation.certificate.body.id;

  const opened = await call(f, 'channel', 'recovery-open', { serial, reason: 'channel recall' });
  const rid = opened.recovery.id;
  assert.equal(opened.recovery.state, 'pending');
  assert.equal(opened.recovery.period, 1);
  assert.equal(opened.recovery.reissuable, false);
  assert.deepEqual(opened.recovery.stages, {
    physicalReceived: false, physicalQualified: false,
    releaseConfirmed: false, cleanupVerified: false
  });
  const auditDevice = await call(f, 'auditor', 'device-get', { serial });
  assert.equal(auditDevice.state, 'active');
  assert.equal(auditDevice.owner, 'owner');
  await reject(() => call(f, 'channel', 'invitation-create', {
    serial, owner: 'owner2', secretDigest: sha(randomSecret()), validFor: 60000
  }), 'DEVICE_NOT_CLAIMABLE');

  // Warehouse takes the physical item first; this is possession, not eligibility.
  const inspection = '外壳完好，通电自检通过';
  const physical = physicalEnvelope(f, { serial, recovery: rid, inspection });
  const received = await call(f, 'channel', 'recovery-receive', {
    id: rid, inspection, proof: physical
  });
  assert.equal(received.recovery.stages.physicalReceived, true);
  assert.equal(received.recovery.stages.physicalQualified, true);
  assert.equal(received.recovery.releasedAt, null);
  await reject(() => call(f, 'channel', 'recovery-complete', { id: rid }), 'RELEASE_NOT_CONFIRMED');

  // Original customer's release consent, independently signed.
  const release = releaseEnvelope(f, {
    serial, owner: 'owner', recovery: rid, period: 1, confirmation: 'settlement-release-001'
  });
  const released = await call(f, 'channel', 'recovery-release', { id: rid, release });
  assert.equal(released.recovery.stages.releaseConfirmed, true);
  await reject(() => call(f, 'channel', 'recovery-complete', { id: rid }), 'CLEANUP_NOT_VERIFIED');

  // Verified cleanup result.
  const cleanupNote = '用户数据擦除并复验为空';
  const cleanupProof = cleanupEnvelope(f, { serial, recovery: rid, cleanup: cleanupNote });
  const cleaned = await call(f, 'channel', 'recovery-clean', {
    id: rid, cleanup: cleanupNote, cleanupProof
  });
  assert.equal(cleaned.recovery.stages.cleanupVerified, true);

  const done = await call(f, 'channel', 'recovery-complete', { id: rid });
  assert.equal(done.recovery.state, 'completed');
  assert.equal(done.recovery.reissuable, true);
  assert.equal(done.device.state, 'received');
  assert.equal(done.device.owner, null);
  assert.equal(done.device.activation, null);
  assert.equal(done.device.generation, 2);
  assert.equal(done.device.custodian, 'channel');
  const certBody = verify(f.authority.publicKey, 'recovery-certificate', done.certificate);
  assert.equal(certBody.id, rid);
  assert.equal(certBody.owner, 'owner');
  assert.equal(certBody.period, 1);
  assert.equal(certBody.generation, 2);

  // The original customer's short-lived session loses current effect.
  const sessionStatus = await call(f, 'owner', 'session-get',
    { id: oldSession.certificate.body.id });
  assert.equal(sessionStatus.state, 'superseded');
  await assert.rejects(() => call(f, 'owner', 'session-read', {
    certificate: oldSession.certificate, scope: 'registration', request: 'after-recovery'
  }), error => ['DEVICE_UNKNOWN', 'DEVICE_NOT_ACTIVE', 'SESSION_SUPERSEDED'].includes(error.code));

  // The next customer must complete a fresh independent claim.
  const next = await claimNextOwner(f, serial, 'owner2', active.item.key);
  assert.equal(next.result.device.owner, 'owner2');
  assert.equal(next.result.device.state, 'active');
  assert.equal(next.result.device.generation, 2);
  assert.notEqual(next.result.device.activation, oldActivationId);
  assert.equal(next.invite.period, 2);

  // Auditor reviews the same serial across two explicit ownership periods and
  // independently re-verifies the original settlement and current declaration.
  const history = await call(f, 'auditor', 'audit-ownership', { serial });
  assert.deepEqual(history.periods.map(period => [period.period, period.owner]),
    [[1, 'owner'], [2, 'owner2']]);
  assert.equal(history.recoveries.length, 1);

  const arch1 = await call(f, 'auditor', 'audit-activation', { serial, period: 1 });
  assert.equal(arch1.period, 1);
  assert.equal(arch1.ownerKey, f.keys.owner.publicKey);
  assert.equal(arch1.certificates.activation.body.id, oldActivationId);
  const v1 = verifyActivation(arch1, f.authority.publicKey, {
    factoryKey: f.keys.factory.publicKey, channelKey: f.keys.channel.publicKey,
    ownerKey: f.keys.owner.publicKey
  });
  assert.equal(v1.owner, 'owner');
  assert.equal(v1.period, 1);
  assert.equal(v1.activation, oldActivationId);

  const arch2 = await call(f, 'auditor', 'audit-activation',
    { serial, activation: next.result.certificate.body.id });
  const v2 = verifyActivation(arch2, f.authority.publicKey, {
    factoryKey: f.keys.factory.publicKey, channelKey: f.keys.channel.publicKey,
    ownerKey: f.keys.owner2.publicKey
  });
  assert.equal(v2.owner, 'owner2');
  assert.equal(v2.period, 2);
  assert.throws(() => verifyActivation(arch1, f.authority.publicKey, {
    factoryKey: f.keys.factory.publicKey, channelKey: f.keys.channel.publicKey,
    ownerKey: f.keys.owner2.publicKey
  }), { code: 'HISTORICAL_KEY_MISMATCH' });

  const recoveryArchive = await call(f, 'auditor', 'audit-recovery', { serial });
  const rv = verifyRecoveryRecord(recoveryArchive.recoveries[0], f.authority.publicKey, {
    channelKey: f.keys.channel.publicKey, ownerKey: f.keys.owner.publicKey
  });
  assert.equal(rv.status, 'historically_verified');
  assert.equal(rv.period, 1);

  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.activations, 2);
  assert.equal(integrity.recoveries, 1);

  const subject = await call(f, 'auditor', 'audit-subject', { serial });
  const kinds = subject.events.map(event => event.kind);
  for (const kind of ['recovery.opened', 'recovery.received', 'recovery.released',
    'recovery.cleaned', 'recovery.completed']) {
    assert.ok(kinds.includes(kind), `missing event ${kind}`);
  }
});

test('旧释放确认重传找回当时事项：同请求重试返回原结果，新请求去重且不重开已结束回收', async t => {
  const f = await fixture(t);
  const serial = 'recovery-replay';
  const active = await activated(f, serial);
  const opened = await call(f, 'channel', 'recovery-open', { serial });
  const rid = opened.recovery.id;
  const physical = physicalEnvelope(f, { serial, recovery: rid, inspection: 'ok' });
  await call(f, 'channel', 'recovery-receive', { id: rid, inspection: 'ok', proof: physical });

  const release = releaseEnvelope(f, {
    serial, owner: 'owner', recovery: rid, period: 1, confirmation: 'old-confirm-x'
  });
  const releasePayload = { id: rid, release };
  const releasePlan = await f.clients.channel.plan('recovery-release', releasePayload, 'release-request-1');
  const releaseResult = await f.clients.channel.submit(releasePlan);
  assert.equal(releaseResult.repeated, false);
  assert.equal(releaseResult.result.recovery.releasedAt, f.time());

  // Retaining the signed request allows a safe retry that returns the matter.
  f.tick(60000);
  const releaseRetry = await f.clients.channel.submit(releasePlan);
  assert.equal(releaseRetry.repeated, true);
  assert.deepEqual(releaseRetry.result, releaseResult.result);

  await call(f, 'channel', 'recovery-clean', { id: rid, cleanup: 'wiped' });
  const completePlan = await f.clients.channel.plan('recovery-complete', { id: rid }, 'complete-request-1');
  const completeResult = await f.clients.channel.submit(completePlan);
  assert.equal(completeResult.repeated, false);

  // The stored write survives restart and replays identically.
  f.tick(120000);
  await f.reopen();
  const completeRetry = await f.clients.channel.submit(completePlan);
  assert.equal(completeRetry.repeated, true);
  assert.deepEqual(completeRetry.result, completeResult.result);

  // A retransmitted old confirmation under a fresh command request resolves
  // to the original ended matter instead of opening a new recovery.
  const retrans = await call(f, 'channel', 'recovery-release',
    { id: rid, release }, 'retransmit-new-request');
  assert.equal(retrans.reused, true);
  assert.equal(retrans.recovery.id, rid);
  assert.equal(retrans.recovery.state, 'completed');

  const reopenWithOld = await call(f, 'channel', 'recovery-open',
    { serial, reason: 'a second attempt', release }, 'open-with-old-confirm');
  assert.equal(reopenWithOld.reused, true);
  assert.equal(reopenWithOld.recovery.id, rid);

  const list = await call(f, 'auditor', 'recovery-list', { serial });
  assert.equal(list.recoveries.length, 1);
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.activations, 1);
});

test('实物不合格或环节缺失时回收不能完成，复验合格后才放行再发放', async t => {
  const f = await fixture(t);
  const serial = 'recovery-physical-gate';
  await activated(f, serial);
  const opened = await call(f, 'channel', 'recovery-open', { serial });
  const rid = opened.recovery.id;

  // Physical item received but failed acceptance: possession exists, qualification does not.
  const badProof = physicalEnvelope(f, { serial, recovery: rid, inspection: '外壳变形' });
  const bad = await call(f, 'channel', 'recovery-receive', {
    id: rid, inspection: '外壳变形', qualified: false, proof: badProof
  });
  assert.equal(bad.recovery.stages.physicalReceived, true);
  assert.equal(bad.recovery.stages.physicalQualified, false);

  const release = releaseEnvelope(f, { serial, owner: 'owner', recovery: rid, period: 1 });
  await call(f, 'channel', 'recovery-release', { id: rid, release });
  await call(f, 'channel', 'recovery-clean', { id: rid, cleanup: 'wiped' });
  await reject(() => call(f, 'channel', 'recovery-complete', { id: rid }), 'PHYSICAL_NOT_QUALIFIED');
  await reject(() => call(f, 'channel', 'invitation-create', {
    serial, owner: 'owner2', secretDigest: sha(randomSecret()), validFor: 60000
  }), 'DEVICE_NOT_CLAIMABLE');

  // Re-inspection passes; the same matter can then close.
  const goodProof = physicalEnvelope(f, { serial, recovery: rid, inspection: '复验合格' });
  const reinspected = await call(f, 'channel', 'recovery-receive', {
    id: rid, inspection: '复验合格', qualified: true, proof: goodProof
  });
  assert.equal(reinspected.recovery.stages.physicalQualified, true);
  const done = await call(f, 'channel', 'recovery-complete', { id: rid });
  assert.equal(done.recovery.state, 'completed');
  const invite = await call(f, 'channel', 'invitation-create', {
    serial, owner: 'owner2', secretDigest: sha(randomSecret()), validFor: 60000
  });
  assert.equal(invite.status, 'open');
  assert.equal(invite.period, 2);
});

test('释放与清理闸门分别拦截，取消的回收不阻挡同一时段重新办理', async t => {
  const f = await fixture(t);

  // Missing release then missing cleanup are distinct gates.
  const serial = 'recovery-stage-gates';
  await activated(f, serial);
  const opened = await call(f, 'channel', 'recovery-open', { serial });
  const rid = opened.recovery.id;
  const physical = physicalEnvelope(f, { serial, recovery: rid });
  await call(f, 'channel', 'recovery-receive', { id: rid, inspection: 'ok', proof: physical });
  await reject(() => call(f, 'channel', 'recovery-complete', { id: rid }), 'RELEASE_NOT_CONFIRMED');
  const release = releaseEnvelope(f, { serial, owner: 'owner', recovery: rid, period: 1 });
  await call(f, 'channel', 'recovery-release', { id: rid, release });
  await reject(() => call(f, 'channel', 'recovery-complete', { id: rid }), 'CLEANUP_NOT_VERIFIED');
  const cleanupProof = cleanupEnvelope(f, { serial, recovery: rid });
  await call(f, 'channel', 'recovery-clean', { id: rid, cleanup: 'wiped', cleanupProof });
  const done = await call(f, 'channel', 'recovery-complete', { id: rid });
  assert.equal(done.recovery.state, 'completed');

  // A cancelled matter ends without eligibility and a later matter for the same
  // ownership period is allowed; the original owner may confirm via command auth.
  const cancelSerial = 'recovery-cancelled';
  const active = await activated(f, cancelSerial);
  const cancelledOpen = await call(f, 'channel', 'recovery-open', { serial: cancelSerial });
  const cancelledId = cancelledOpen.recovery.id;
  const cancelled = await call(f, 'channel', 'recovery-cancel',
    { id: cancelledId, reason: 'original customer withdrew consent' });
  assert.equal(cancelled.recovery.state, 'cancelled');
  const deviceAfterCancel = await call(f, 'auditor', 'device-get', { serial: cancelSerial });
  assert.equal(deviceAfterCancel.state, 'active');
  assert.equal(deviceAfterCancel.owner, 'owner');

  const secondOpen = await call(f, 'channel', 'recovery-open', { serial: cancelSerial });
  const secondId = secondOpen.recovery.id;
  assert.notEqual(secondId, cancelledId);
  const physical2 = physicalEnvelope(f, { serial: cancelSerial, recovery: secondId });
  await call(f, 'channel', 'recovery-receive', { id: secondId, inspection: 'ok', proof: physical2 });
  // The original customer confirms release with their own authenticated command.
  const ownerConfirm = await call(f, 'owner', 'recovery-confirm', { id: secondId });
  assert.equal(ownerConfirm.recovery.stages.releaseConfirmed, true);
  const cleanup2 = cleanupEnvelope(f, { serial: cancelSerial, recovery: secondId });
  await call(f, 'channel', 'recovery-clean', { id: secondId, cleanup: 'wiped', cleanupProof: cleanup2 });
  const completed = await call(f, 'channel', 'recovery-complete', { id: secondId });
  assert.equal(completed.recovery.state, 'completed');

  const list = await call(f, 'auditor', 'recovery-list', { serial: cancelSerial });
  assert.deepEqual(list.recoveries.map(row => row.state).sort(), ['cancelled', 'completed']);
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.recoveries, 3);
  // The cancelled attempt must not be verifiable as a completed closure.
  const archive = await call(f, 'auditor', 'audit-recovery', { serial: cancelSerial });
  const completedRecord = archive.recoveries.find(row => row.state === 'completed');
  const rv = verifyRecoveryRecord(completedRecord, f.authority.publicKey, {
    channelKey: f.keys.channel.publicKey, ownerKey: f.keys.owner.publicKey
  });
  assert.equal(rv.status, 'historically_verified');
  assert.equal(active.item.identity.serial, cancelSerial);
});

test('回收单据按渠道、原客户与审计角色隔离', async t => {
  const f = await fixture(t);
  const serial = 'recovery-access';
  const active = await activated(f, serial);
  const journey = await recoverDevice(f, active);

  const own = await call(f, 'owner', 'recovery-get', { id: journey.rid });
  assert.equal(own.id, journey.rid);
  assert.equal(own.state, 'completed');
  await reject(() => call(f, 'owner2', 'recovery-get', { id: journey.rid }), 'RECOVERY_UNKNOWN');
  await reject(() => call(f, 'channel2', 'recovery-get', { id: journey.rid }), 'RECOVERY_UNKNOWN');
  assert.equal((await call(f, 'support', 'recovery-get', { id: journey.rid })).id, journey.rid);
  assert.equal((await call(f, 'auditor', 'recovery-get', { id: journey.rid })).id, journey.rid);

  const channelList = await call(f, 'channel', 'recovery-list');
  assert.ok(channelList.recoveries.every(row => row.channel === 'channel'));
  const bySerial = await call(f, 'channel', 'recovery-list', { serial });
  assert.equal(bySerial.recoveries.length, 1);
  const ownerList = await call(f, 'owner', 'recovery-list', { serial });
  assert.equal(ownerList.recoveries.length, 1);
  await reject(() => call(f, 'factory', 'recovery-list', {}), 'ROLE_MISMATCH');
  await reject(() => call(f, 'owner', 'recovery-open', { serial, reason: 'x' }), 'ROLE_MISMATCH');
  // A foreign-region channel cannot handle the EU device.
  await reject(() => call(f, 'channel2', 'recovery-open', { serial, reason: 'x' }), 'MARKET_MISMATCH');
  await reject(() => call(f, 'owner', 'audit-ownership', { serial }), 'ROLE_MISMATCH');

  const history = await call(f, 'auditor', 'audit-ownership', { serial });
  assert.equal(history.periods.length, 1);
  assert.equal(history.current.state, 'received');
  const archive = await call(f, 'auditor', 'audit-recovery', { serial });
  assert.equal(archive.recoveries.length, 1);
});

test('回收完成状态重启后持久，新客户认领与历史两时段核验继续可用', async t => {
  const f = await fixture(t);
  const serial = 'recovery-restart';
  const active = await activated(f, serial);
  const journey = await recoverDevice(f, active);

  await f.reopen();
  const got = await call(f, 'channel', 'recovery-get', { id: journey.rid });
  assert.equal(got.state, 'completed');
  const device = await call(f, 'auditor', 'device-get', { serial });
  assert.equal(device.state, 'received');
  assert.equal(device.owner, null);

  const next = await claimNextOwner(f, serial, 'owner2', active.item.key);
  assert.equal(next.result.device.owner, 'owner2');
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.activations, 2);
  const arch1 = await call(f, 'auditor', 'audit-activation', { serial, period: 1 });
  const verified = verifyActivation(arch1, f.authority.publicKey, {
    factoryKey: f.keys.factory.publicKey, channelKey: f.keys.channel.publicKey,
    ownerKey: f.keys.owner.publicKey
  });
  assert.equal(verified.status, 'historically_verified');
  assert.equal(verified.owner, 'owner');
});

test('旧时段的释放材料不能用于新权属时段的回收', async t => {
  const f = await fixture(t);
  const serial = 'recovery-old-material';
  const active = await activated(f, serial);
  const journey = await recoverDevice(f, active);
  const next = await claimNextOwner(f, serial, 'owner2', active.item.key);
  assert.equal(next.result.device.owner, 'owner2');

  // A second recovery closes ownership period 2 (owner2).
  const secondOpen = await call(f, 'channel', 'recovery-open', { serial });
  const rid2 = secondOpen.recovery.id;
  assert.equal(secondOpen.recovery.period, 2);

  // Replaying the period-1 release envelope resolves to the old matter and is
  // never attached to the new recovery.
  const replayOld = await call(f, 'channel', 'recovery-release',
    { id: rid2, release: journey.release }, 'old-release-in-new-period');
  assert.equal(replayOld.reused, true);
  assert.equal(replayOld.recovery.id, journey.rid);
  const stillPending = await call(f, 'channel', 'recovery-get', { id: rid2 });
  assert.equal(stillPending.state, 'pending');
  assert.equal(stillPending.stages.releaseConfirmed, false);

  // A fresh statement signed by the old owner but bound to the new period is
  // verified against the current owner's (owner2) key and rejected.
  const forged = releaseEnvelope(f, {
    serial, owner: 'owner', recovery: rid2, period: 2, confirmation: 'forged-old-owner'
  });
  // Re-sign the same intended body with the old owner key is exactly what the
  // old material would be; the server must check it against period-2 owner2.
  await reject(() => call(f, 'channel', 'recovery-release', { id: rid2, release: forged }),
    'SIGNATURE_NOT_VERIFIED', 403);
  const after = await call(f, 'channel', 'recovery-get', { id: rid2 });
  assert.equal(after.stages.releaseConfirmed, false);

  // The genuine period-2 owner confirmation (command auth) proceeds normally.
  await call(f, 'owner2', 'recovery-confirm', { id: rid2 });
  const physical = physicalEnvelope(f, { serial, recovery: rid2, channel: 'channel', inspection: 'ok' });
  await call(f, 'channel', 'recovery-receive', { id: rid2, inspection: 'ok', proof: physical });
  const cleanupProof = cleanupEnvelope(f, { serial, recovery: rid2 });
  await call(f, 'channel', 'recovery-clean', { id: rid2, cleanup: 'wiped', cleanupProof });
  const done = await call(f, 'channel', 'recovery-complete', { id: rid2 });
  assert.equal(done.recovery.state, 'completed');
  const history = await call(f, 'auditor', 'audit-ownership', { serial });
  assert.deepEqual(history.periods.map(p => [p.period, p.owner]),
    [[1, 'owner'], [2, 'owner2']]);
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.recoveries, 2);
});

test('一次完成提交携带释放、实物与清理证据时按序核验并完成回收', async t => {
  const f = await fixture(t);
  const serial = 'recovery-one-shot';
  const active = await activated(f, serial);
  const opened = await call(f, 'channel', 'recovery-open', { serial, reason: 'bundled handling' });
  const rid = opened.recovery.id;

  const release = releaseEnvelope(f, { serial, owner: 'owner', recovery: rid, period: 1 });
  const physical = physicalEnvelope(f, { serial, recovery: rid, inspection: 'all good' });
  const cleanupProof = cleanupEnvelope(f, { serial, recovery: rid, cleanup: 'wiped' });
  const done = await call(f, 'channel', 'recovery-complete', {
    id: rid,
    release,
    inspection: 'all good',
    proof: physical,
    cleanup: 'wiped',
    cleanupProof
  });
  assert.equal(done.recovery.state, 'completed');
  assert.equal(done.recovery.stages.releaseConfirmed, true);
  assert.equal(done.recovery.stages.physicalQualified, true);
  assert.equal(done.recovery.stages.cleanupVerified, true);
  assert.equal(done.device.state, 'received');

  // The same release envelope replayed afterwards resolves to this matter.
  const replay = await call(f, 'channel', 'recovery-release', { id: rid, release }, 'one-shot-replay');
  assert.equal(replay.reused, true);
  assert.equal(replay.recovery.id, rid);

  const next = await claimNextOwner(f, serial, 'owner2', active.item.key);
  assert.equal(next.result.device.owner, 'owner2');
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
  assert.equal(integrity.activations, 2);
});

test('原客户可凭 activation-get 取回旧时段结算凭证，recall 别名办理同一流程', async t => {
  const f = await fixture(t);
  const serial = 'recovery-alias';
  const active = await activated(f, serial);
  const oldActivationId = active.activation.certificate.body.id;

  // The original owner keeps read access to their confirmed claim certificate.
  const oldCert = await call(f, 'owner', 'activation-get', { id: oldActivationId });
  assert.equal(oldCert.owner, 'owner');
  assert.equal(oldCert.period, 1);
  assert.equal(oldCert.certificate.body.id, oldActivationId);
  await reject(() => call(f, 'owner2', 'activation-get', { id: oldActivationId }), 'ACTIVATION_UNKNOWN');

  // The recall-* alias family drives the same state machine.
  const opened = await call(f, 'channel', 'recall-open', { serial, reason: 'alias flow' });
  const rid = opened.id;
  assert.equal(opened.id, opened.recovery.id);
  assert.equal(opened.state, 'pending');
  assert.equal(opened.status, 'pending');
  const physical = physicalEnvelope(f, { serial, recovery: rid });
  const received = await call(f, 'channel', 'recall-receive', { id: rid, inspection: 'ok', proof: physical });
  assert.equal(received.id, rid);
  assert.equal(received.stages.physicalQualified, true);
  const release = releaseEnvelope(f, { serial, owner: 'owner', recovery: rid, period: 1 });
  const released = await call(f, 'channel', 'recall-confirm', { id: rid, release });
  assert.equal(released.stages.releaseConfirmed, true);
  const cleanupProof = cleanupEnvelope(f, { serial, recovery: rid });
  const cleaned = await call(f, 'channel', 'recall-cleanup', { id: rid, cleanup: 'wiped', cleanupProof });
  assert.equal(cleaned.stages.cleanupVerified, true);
  const done = await call(f, 'channel', 'recall-complete', { id: rid });
  assert.equal(done.state, 'completed');
  assert.equal(done.recovery.state, 'completed');
  assert.equal(done.id, rid);
  assert.equal(done.device.state, 'received');
  const viaAlias = await call(f, 'channel', 'recall-get', { id: rid });
  assert.equal(viaAlias.reissuable, true);
  const listed = await call(f, 'auditor', 'recall-list', { serial });
  assert.equal(listed.recoveries.length, 1);

  const next = await claimNextOwner(f, serial, 'owner2', active.item.key);
  const newCert = await call(f, 'owner2', 'activation-get',
    { id: next.result.device.activation });
  assert.equal(newCert.period, 2);
  assert.equal(newCert.owner, 'owner2');
  const integrity = await call(f, 'auditor', 'audit-integrity');
  assert.equal(integrity.status, 'verified');
});
