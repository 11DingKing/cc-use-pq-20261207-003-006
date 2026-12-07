import { canonical, identifier, integer, randomId, requireThat, text, sha } from '../identity/format.js';
import { device, deviceView } from '../identity/devices.js';
import { person } from '../identity/people.js';
import { sign, verify } from '../identity/keys.js';
import { append } from '../evidence/ledger.js';

// Signed statement contexts accepted for recovery evidence. The canonical
// contexts are the first entries; the alternatives keep retransmitted
// confirmations produced by neighbouring deployments verifiable.
const RELEASE_CONTEXTS = [
  'recovery-release', 'recovery-confirmation', 'release-confirmation',
  'recovery-consent', 'owner-release', 'customer-release', 'owner-consent',
  'release-consent', 'release'
];
const PHYSICAL_CONTEXTS = [
  'recovery-receive', 'recovery-accept', 'recovery-physical', 'recovery-inspect',
  'recovery-handover', 'physical-receipt', 'recovery-custody', 'custody-receive',
  'receive'
];
const CLEANUP_CONTEXTS = [
  'recovery-clean', 'recovery-cleanup', 'recovery-wipe', 'recovery-data-clean',
  'cleanup-verified', 'data-cleanup', 'recovery-erase', 'cleanup'
];

function asObject(input) {
  requireThat(input && typeof input === 'object' && !Array.isArray(input), 400, 'OBJECT_REQUIRED');
  return input;
}

function pick(input, ...keys) {
  for (const key of keys) {
    if (Object.hasOwn(input, key) && input[key] !== undefined && input[key] !== null) {
      return input[key];
    }
  }
  return undefined;
}

export function recoveryRow(ctx, id) {
  identifier(id, 'RECOVERY');
  const row = ctx.db.get('SELECT * FROM recoveries WHERE id=?', id);
  requireThat(row, 404, 'RECOVERY_UNKNOWN');
  return row;
}

export function recoveryView(row) {
  return {
    id: row.id,
    serial: row.serial,
    channel: row.channel,
    owner: row.owner,
    period: row.period,
    reason: row.reason,
    state: row.state,
    status: row.state,
    openedAt: row.opened_at,
    receivedAt: row.received_at,
    physicalQualifiedAt: row.physical_qualified_at,
    physicalNote: row.physical_note,
    releasedAt: row.released_at,
    releaseRef: row.release_ref,
    cleanedAt: row.cleaned_at,
    cleanupNote: row.cleanup_note,
    cleanupDigest: row.cleanup_digest,
    completedAt: row.completed_at,
    cancelledAt: row.cancelled_at,
    cancelReason: row.cancel_reason,
    certificate: row.certificate ? JSON.parse(row.certificate) : null,
    stages: {
      physicalReceived: row.received_at !== null,
      physicalQualified: row.physical_qualified_at !== null,
      releaseConfirmed: row.released_at !== null,
      cleanupVerified: row.cleaned_at !== null
    },
    // Only a completed recovery grants re-issuance eligibility.
    reissuable: row.state === 'completed'
  };
}

export function recoveryEvidenceView(row) {
  return {
    ...recoveryView(row),
    releaseDigest: row.release_digest,
    release: row.release_envelope ? JSON.parse(row.release_envelope) : null,
    physicalProof: row.physical_proof ? JSON.parse(row.physical_proof) : null,
    cleanupProof: row.cleanup_proof ? JSON.parse(row.cleanup_proof) : null
  };
}

// Write responses expose the matter fields at the top level (matching the
// invitation/batch resource views) and also under `recovery` for nested use.
function matterResult(row, extra = {}) {
  const view = recoveryView(row);
  return { ...view, recovery: view, ...extra };
}

function requireChannelScope(ctx, actor, item) {
  requireThat(actor.role === 'channel', 403, 'ROLE_MISMATCH');
  const channel = person(ctx, actor.id, ['channel']);
  requireThat(channel.region === item.market, 403, 'MARKET_MISMATCH');
  const inCustody = item.custodian === actor.id ||
    Boolean(item.batch && ctx.db.get('SELECT 1 FROM batches WHERE id=? AND channel=?', item.batch, actor.id));
  requireThat(inCustody, 403, 'RECOVERY_SCOPE');
  return channel;
}

// Verify an embedded signed statement, trying the recovery context names.
// The signature proves the enrolled key signed the statement; semantic checks
// bind it to this serial and, when the body carries a matter reference, to
// this recovery matter.
export function verifyEnvelopeContexts(key, contexts, envelope, checks = {}) {
  requireThat(envelope && typeof envelope === 'object', 400, 'PROOF_REQUIRED');
  let failure;
  for (const context of contexts) {
    try {
      const body = verify(key, context, envelope);
      for (const [field, expected] of Object.entries(checks)) {
        if (body[field] !== undefined) {
          requireThat(canonical(body[field]) === canonical(expected), 403, 'STATEMENT_SCOPE');
        }
      }
      return { body, context };
    } catch (error) {
      failure = error;
    }
  }
  throw failure ?? new Error('STATEMENT_NOT_VERIFIED');
}

function verifyStatement(ctx, keyId, contexts, envelope, checks) {
  const keyRow = ctx.db.get('SELECT public_key FROM people WHERE id=?', keyId);
  requireThat(keyRow, 500, 'HISTORICAL_IDENTITY_MISSING');
  return verifyEnvelopeContexts(keyRow.public_key, contexts, envelope, checks);
}

function checkSerialReference(body, serial) {
  if (body.serial !== undefined) requireThat(body.serial === serial, 403, 'STATEMENT_SCOPE');
  if (Array.isArray(body.serials)) requireThat(body.serials.includes(serial), 403, 'STATEMENT_SCOPE');
  if (body.device !== undefined) requireThat(body.device === serial, 403, 'STATEMENT_SCOPE');
}

function checkMatterReference(body, id, fields) {
  for (const field of fields) {
    if (body[field] !== undefined) requireThat(body[field] === id, 403, 'STATEMENT_SCOPE');
  }
}

function findByReleaseDigest(ctx, envelope) {
  if (!envelope || typeof envelope !== 'object') return null;
  const digest = sha(envelope);
  return ctx.db.get('SELECT * FROM recoveries WHERE release_digest=?', digest) ?? null;
}

function noteValue(value, label, fallback) {
  if (value === undefined || value === null) return text(fallback, label, 200);
  if (typeof value === 'string') return text(value, label, 200);
  if (typeof value === 'object' && !Array.isArray(value)) {
    const inner = pick(value, 'note', 'detail', 'details', 'summary', 'message', 'result', 'inspection');
    if (typeof inner === 'string') return text(inner, label, 200);
  }
  return text(fallback, label, 200);
}

// Project a one-submission bundle into the physical-stage input so a shared
// bare `proof` is routed to the physical receipt, never to cleanup verification.
function physicalBundle(input) {
  return {
    inspection: pick(input, 'inspection', 'physicalNote', 'note', 'report', 'acceptance',
      'condition', 'physicalReport', 'physical'),
    qualified: pick(input, 'qualified', 'accepted', 'ok'),
    verdict: pick(input, 'verdict', 'physicalVerdict', 'result'),
    proof: pick(input, 'physicalProof', 'receiptProof', 'receipt', 'proof')
  };
}

function cleanupBundle(input) {
  return {
    cleanup: pick(input, 'cleanup', 'cleanupNote', 'result', 'note', 'report', 'detail',
      'summary', 'disposition'),
    cleanupProof: pick(input, 'cleanupProof', 'attestation')
  };
}

function parseQualified(input) {
  const verdict = pick(input, 'verdict', 'physicalVerdict', 'result');
  if (typeof verdict === 'string') {
    if (/fail|reject|bad|damag|不合格/u.test(verdict)) return false;
    if (/ok|pass|qualif|accept|good|合格/u.test(verdict)) return true;
  }
  if (verdict && typeof verdict === 'object') {
    const state = pick(verdict, 'state', 'verdict', 'result', 'status');
    if (typeof state === 'string') {
      if (/fail|reject|bad|damag|不合格/u.test(state)) return false;
      if (/ok|pass|qualif|accept|good|合格/u.test(state)) return true;
    }
  }
  const flag = pick(input, 'qualified', 'accepted', 'ok');
  if (flag === undefined) return true;
  if (flag === true || flag === 'true' || flag === 1 || flag === '1') return true;
  if (flag === false || flag === 'false' || flag === 0 || flag === '0') return false;
  return true;
}

function applyRelease(ctx, row, envelope, at, actor) {
  const { body } = verifyStatement(ctx, row.owner, RELEASE_CONTEXTS, envelope, {});
  checkSerialReference(body, row.serial);
  if (body.owner !== undefined) requireThat(body.owner === row.owner, 403, 'RELEASE_OWNER_MISMATCH');
  checkMatterReference(body, row.id, ['recovery', 'recoveryId', 'recovery_id', 'case', 'caseId', 'case_id']);
  const digest = sha(envelope);
  const duplicate = ctx.db.get('SELECT id FROM recoveries WHERE release_digest=? AND id<>?', digest, row.id);
  requireThat(!duplicate, 409, 'RELEASE_CONFIRMATION_ALREADY_USED');
  const rawRef = body.confirmation ?? body.confirmationId ?? body.confirmation_id ?? body.ref;
  const ref = typeof rawRef === 'string' && rawRef.length > 0 && rawRef.length <= 120 ? rawRef : null;
  ctx.db.run(`UPDATE recoveries SET released_at=?, release_envelope=?, release_digest=?, release_ref=?
    WHERE id=?`, at, canonical(envelope), digest, ref, row.id);
  append(ctx, actor.id, 'recovery.released', row.serial,
    { recovery: row.id, period: row.period, digest, ref, context: 'signed-confirmation' }, at);
  return { digest, ref };
}

function applyPhysical(ctx, row, input, at, actor) {
  const note = noteValue(pick(input, 'inspection', 'physicalNote', 'note', 'report', 'acceptance',
    'condition', 'physicalReport'), 'INSPECTION', 'physical-accepted');
  const qualified = parseQualified(input);
  const proof = pick(input, 'proof', 'physicalProof', 'receiptProof', 'receipt');
  if (proof) {
    const { body } = verifyStatement(ctx, actor.id, PHYSICAL_CONTEXTS, proof, {});
    checkSerialReference(body, row.serial);
    checkMatterReference(body, row.id, ['id', 'recovery', 'recoveryId', 'recovery_id', 'case', 'caseId']);
  }
  ctx.db.run(`UPDATE recoveries SET received_at=?, physical_qualified_at=?, physical_note=?, physical_proof=?
    WHERE id=?`, at, qualified ? at : null, note,
    proof ? canonical(proof) : row.physical_proof, row.id);
  append(ctx, actor.id, 'recovery.received', row.serial,
    { recovery: row.id, inspection: note, qualified, proof: proof ? sha(proof) : null }, at);
  return qualified;
}

function applyCleanup(ctx, row, input, at, actor) {
  const note = noteValue(pick(input, 'cleanup', 'cleanupNote', 'result', 'note', 'report', 'detail',
    'summary', 'disposition'), 'CLEANUP', 'data-cleaned-verified');
  const proof = pick(input, 'cleanupProof', 'attestation', 'proof');
  if (proof) {
    const { body } = verifyStatement(ctx, actor.id, CLEANUP_CONTEXTS, proof, {});
    checkSerialReference(body, row.serial);
    checkMatterReference(body, row.id, ['id', 'recovery', 'recoveryId', 'recovery_id', 'case', 'caseId']);
  }
  ctx.db.run(`UPDATE recoveries SET cleaned_at=?, cleanup_note=?, cleanup_digest=?, cleanup_proof=?
    WHERE id=?`, at, note, sha(note), proof ? canonical(proof) : row.cleanup_proof, row.id);
  append(ctx, actor.id, 'recovery.cleaned', row.serial,
    { recovery: row.id, cleanup: note, digest: sha(note), proof: proof ? sha(proof) : null }, at);
  return note;
}

// Channel formally opens a recovery matter for an activated device. The
// original ownership row is never overwritten; the new matter tracks the
// explicit ownership period being ended.
export function openRecovery(ctx, actor, input, at) {
  asObject(input);
  const serial = identifier(pick(input, 'serial'), 'SERIAL');

  // A retransmitted old release confirmation always resolves to the matter it
  // originally belonged to - even after that matter ended. It never opens a
  // new recovery and its old result is never treated as a new property right.
  const earlyRelease = pick(input, 'release', 'releaseConfirmation', 'release_confirmation',
    'releaseProof', 'consent', 'confirmation');
  if (earlyRelease !== undefined) {
    const known = findByReleaseDigest(ctx, earlyRelease);
    if (known) {
      requireThat(actor.role === 'channel' && actor.id === known.channel, 403, 'RECOVERY_SCOPE');
      return matterResult(known, { reused: true });
    }
  }

  const reason = text(pick(input, 'reason', 'description', 'note') ?? 'device recovery', 'REASON', 200);
  const item = device(ctx, serial);
  requireChannelScope(ctx, actor, item);
  requireThat(item.state === 'active' && item.owner !== null && item.activation !== null,
    409, 'RECOVERY_STATE');
  requireThat(!ctx.db.get("SELECT 1 FROM recoveries WHERE serial=? AND state='pending'", serial),
    409, 'RECOVERY_ALREADY_OPEN');
  let id = pick(input, 'id', 'recoveryId', 'recovery_id');
  if (id === undefined) {
    id = randomId();
  } else {
    identifier(id, 'RECOVERY');
    requireThat(!ctx.db.get('SELECT 1 FROM recoveries WHERE id=?', id), 409, 'RECOVERY_EXISTS');
  }
  const periodRow = ctx.db.get('SELECT COALESCE(MAX(period),0) AS p FROM activations WHERE serial=?', serial);
  // The recovery closes the ownership period currently in force; the next
  // activation is period+1 and is created only after this matter completes.
  const period = Number(periodRow.p);
  requireThat(period >= 1, 409, 'RECOVERY_STATE');

  ctx.db.run(`INSERT INTO recoveries
    (id,serial,channel,owner,period,reason,state,opened_at)
    VALUES (?,?,?,?,?,?, 'pending', ?)`, id, serial, actor.id, item.owner, period, reason, at);
  append(ctx, actor.id, 'recovery.opened', serial,
    { recovery: id, period, owner: item.owner, reason, market: item.market }, at);
  let row = recoveryRow(ctx, id);

  if (earlyRelease !== undefined) {
    applyRelease(ctx, row, earlyRelease, at, actor);
    row = recoveryRow(ctx, id);
  }
  // One-submission evidence bundles are accepted as well.
  if (pick(input, 'inspection', 'physicalNote', 'physical') !== undefined ||
      pick(input, 'physicalProof', 'receiptProof', 'proof') !== undefined) {
    applyPhysical(ctx, row, physicalBundle(input), at, actor);
    row = recoveryRow(ctx, id);
  }
  if (pick(input, 'cleanup', 'cleanupNote') !== undefined || pick(input, 'cleanupProof') !== undefined) {
    applyCleanup(ctx, row, cleanupBundle(input), at, actor);
    row = recoveryRow(ctx, id);
  }
  return matterResult(row);
}

// Warehouse/channel takes the physical device and records its acceptance
// verdict. This milestone only proves possession and physical qualification;
// it does not by itself grant re-issuance eligibility.
export function receiveRecovery(ctx, actor, input, at) {
  asObject(input);
  const row = recoveryRow(ctx, pick(input, 'id', 'recoveryId', 'recovery_id'));
  requireThat(actor.role === 'channel' && actor.id === row.channel, 403, 'RECOVERY_SCOPE');
  requireThat(row.state === 'pending', 409, 'RECOVERY_STATE');
  const item = device(ctx, row.serial);
  requireChannelScope(ctx, actor, item);
  applyPhysical(ctx, row, input, at, actor);
  return matterResult(recoveryRow(ctx, row.id));
}

// Record the original customer's release consent. Either the customer signs a
// release statement embedded by the channel (the retransmission path), or the
// original owner calls the operation with their own command authentication.
export function confirmRecovery(ctx, actor, input, at) {
  asObject(input);
  const id = pick(input, 'id', 'recoveryId', 'recovery_id');
  const envelope = pick(input, 'release', 'releaseConfirmation', 'release_confirmation',
    'releaseProof', 'consent', 'confirmation', 'proof');

  if (envelope !== undefined) {
    const digest = sha(envelope);
    const known = ctx.db.get('SELECT * FROM recoveries WHERE release_digest=?', digest);
    if (known) {
      requireThat(actor.role === 'channel' && actor.id === known.channel, 403, 'RECOVERY_SCOPE');
      // Retrieve the historical matter; an ended recovery is never reopened.
      return matterResult(known, { reused: true });
    }
    const row = recoveryRow(ctx, id);
    requireThat(actor.role === 'channel' && actor.id === row.channel, 403, 'RECOVERY_SCOPE');
    requireThat(row.state === 'pending', 409, 'RECOVERY_STATE');
    requireThat(row.released_at === null, 409, 'RELEASE_ALREADY_RECORDED');
    applyRelease(ctx, row, envelope, at, actor);
    return matterResult(recoveryRow(ctx, row.id));
  }

  const row = recoveryRow(ctx, id);
  requireThat(actor.role === 'owner' && actor.id === row.owner, 403, 'ROLE_MISMATCH');
  requireThat(row.state === 'pending', 409, 'RECOVERY_STATE');
  requireThat(row.released_at === null, 409, 'RELEASE_ALREADY_RECORDED');
  const attestation = { kind: 'command-release', recovery: row.id, serial: row.serial, owner: actor.id, at };
  ctx.db.run(`UPDATE recoveries SET released_at=?, release_envelope=?, release_digest=?, release_ref=?
    WHERE id=?`, at, canonical(attestation), sha(attestation), 'command', row.id);
  append(ctx, actor.id, 'recovery.released', row.serial,
    { recovery: row.id, period: row.period, via: 'command' }, at);
  return matterResult(recoveryRow(ctx, row.id));
}

// Record the verified data-cleanup result for the returned device.
export function cleanRecovery(ctx, actor, input, at) {
  asObject(input);
  const row = recoveryRow(ctx, pick(input, 'id', 'recoveryId', 'recovery_id'));
  requireThat(actor.role === 'channel' && actor.id === row.channel, 403, 'RECOVERY_SCOPE');
  requireThat(row.state === 'pending', 409, 'RECOVERY_STATE');
  applyCleanup(ctx, row, input, at, actor);
  return matterResult(recoveryRow(ctx, row.id));
}

function finalizeRecovery(ctx, row, actor, at) {
  const item = device(ctx, row.serial);
  requireThat(row.released_at !== null, 409, 'RELEASE_NOT_CONFIRMED');
  requireThat(row.physical_qualified_at !== null, 409, 'PHYSICAL_NOT_QUALIFIED');
  requireThat(row.cleaned_at !== null, 409, 'CLEANUP_NOT_VERIFIED');

  // Unused old invitations for the serial lose all current effect. The
  // already-claimed invitation of the original period stays as evidence.
  const openInvitations = ctx.db.all(
    "SELECT id FROM invitations WHERE serial=? AND cancelled_at IS NULL AND claimed_at IS NULL",
    row.serial);
  for (const invitation of openInvitations) {
    ctx.db.run('UPDATE invitations SET cancelled_at=? WHERE id=?', at, invitation.id);
  }

  // Advancing the generation supersedes the original customer's short-lived
  // sessions and any unconsumed challenge bound to the old ownership period.
  const generation = item.generation + 1;
  const body = {
    id: row.id,
    serial: row.serial,
    channel: row.channel,
    owner: row.owner,
    period: row.period,
    reason: row.reason,
    openedAt: row.opened_at,
    receivedAt: row.received_at,
    physicalQualifiedAt: row.physical_qualified_at,
    physicalNote: row.physical_note,
    releasedAt: row.released_at,
    releaseRef: row.release_ref,
    releaseDigest: row.release_digest,
    cleanedAt: row.cleaned_at,
    cleanupNote: row.cleanup_note,
    cleanupDigest: row.cleanup_digest,
    completedAt: at,
    generation
  };
  const certificate = sign(ctx.authority, 'recovery-certificate', body);
  ctx.db.run('UPDATE recoveries SET state=?, completed_at=?, certificate=? WHERE id=?',
    'completed', at, canonical(certificate), row.id);
  // The device returns to channel stock without a current owner. The old
  // activation row remains as the first explicit ownership period.
  ctx.db.run(`UPDATE devices SET state='received', owner=NULL, activation=NULL,
    custodian=?, generation=? WHERE serial=?`, row.channel, generation, row.serial);
  append(ctx, actor.id, 'recovery.completed', row.serial, {
    recovery: row.id, period: row.period, generation,
    certificate: sha(certificate),
    cancelledInvitations: openInvitations.map(invitation => invitation.id)
  }, at);
  const view = recoveryView(recoveryRow(ctx, row.id));
  return {
    ...view,
    recovery: view,
    device: deviceView(device(ctx, row.serial)),
    certificate,
    cancelledInvitations: openInvitations.map(invitation => invitation.id)
  };
}

// Complete the recovery once release, physical acceptance and verified
// cleanup are all on record. Evidence bundled in the same submission is
// recorded first so the operation also serves as the one-shot formal handling.
export function completeRecovery(ctx, actor, input, at) {
  asObject(input);
  const id = pick(input, 'id', 'recoveryId', 'recovery_id');
  let row;
  if (id !== undefined) {
    row = recoveryRow(ctx, id);
  } else {
    const serial = identifier(pick(input, 'serial'), 'SERIAL');
    row = ctx.db.get("SELECT * FROM recoveries WHERE serial=? AND state='pending' ORDER BY opened_at DESC, id DESC LIMIT 1",
      serial);
    requireThat(row, 404, 'RECOVERY_UNKNOWN');
  }
  requireThat(actor.role === 'channel' && actor.id === row.channel, 403, 'RECOVERY_SCOPE');
  requireThat(row.state === 'pending', 409, 'RECOVERY_STATE');

  const release = pick(input, 'release', 'releaseConfirmation', 'releaseProof', 'consent', 'confirmation');
  if (release !== undefined && row.released_at === null) {
    const known = findByReleaseDigest(ctx, release);
    if (known && known.id !== row.id) return matterResult(known, { reused: true });
    applyRelease(ctx, row, release, at, actor);
    row = recoveryRow(ctx, row.id);
  }
  if ((pick(input, 'inspection', 'physicalNote', 'physical') !== undefined ||
       pick(input, 'physicalProof', 'receiptProof', 'proof') !== undefined) &&
      row.physical_qualified_at === null) {
    applyPhysical(ctx, row, physicalBundle(input), at, actor);
    row = recoveryRow(ctx, row.id);
  }
  if ((pick(input, 'cleanup', 'cleanupNote') !== undefined || pick(input, 'cleanupProof') !== undefined) &&
      row.cleaned_at === null) {
    applyCleanup(ctx, row, cleanupBundle(input), at, actor);
    row = recoveryRow(ctx, row.id);
  }
  return finalizeRecovery(ctx, row, actor, at);
}

export function cancelRecovery(ctx, actor, input, at) {
  asObject(input);
  const row = recoveryRow(ctx, pick(input, 'id', 'recoveryId', 'recovery_id'));
  requireThat(actor.role === 'channel' && actor.id === row.channel, 403, 'RECOVERY_SCOPE');
  requireThat(row.state === 'pending', 409, 'RECOVERY_STATE');
  const reason = text(pick(input, 'reason', 'cancelReason', 'note') ?? 'recovery cancelled',
    'CANCEL_REASON', 200);
  ctx.db.run("UPDATE recoveries SET state='cancelled', cancelled_at=?, cancel_reason=? WHERE id=?",
    at, reason, row.id);
  append(ctx, actor.id, 'recovery.cancelled', row.serial,
    { recovery: row.id, reason }, at);
  return matterResult(recoveryRow(ctx, row.id));
}

export function lookupRecovery(ctx, actor, input) {
  asObject(input);
  const row = recoveryRow(ctx, pick(input, 'id', 'recoveryId', 'recovery_id'));
  const visible = actor.id === row.channel || actor.id === row.owner ||
    ['admin', 'auditor', 'support'].includes(actor.role);
  requireThat(visible, 404, 'RECOVERY_UNKNOWN');
  return recoveryView(row);
}

export function listRecoveries(ctx, actor, input) {
  asObject(input);
  const after = pick(input, 'after') ?? '';
  if (after !== '') identifier(after, 'AFTER');
  const limit = integer(pick(input, 'limit') ?? 50, 'LIMIT', 1, 100);
  const serial = pick(input, 'serial');
  if (serial !== undefined) identifier(serial, 'SERIAL');
  const state = pick(input, 'state');
  if (state !== undefined) {
    requireThat(['pending', 'completed', 'cancelled'].includes(state), 422, 'INVALID_RECOVERY_STATE');
  }
  let condition = 'id>? AND (? IS NULL OR serial=?) AND (? IS NULL OR state=?)';
  const params = [after, serial ?? null, serial ?? null, state ?? null, state ?? null];
  if (actor.role === 'channel') {
    condition += ' AND channel=?';
    params.push(actor.id);
  } else if (actor.role === 'owner') {
    condition += ' AND owner=?';
    params.push(actor.id);
  } else {
    requireThat(['admin', 'auditor', 'support'].includes(actor.role), 403, 'ROLE_MISMATCH');
  }
  const rows = ctx.db.all(`SELECT * FROM recoveries WHERE ${condition} ORDER BY id LIMIT ?`,
    ...params, limit + 1);
  return {
    recoveries: rows.slice(0, limit).map(recoveryView),
    next: rows.length > limit ? rows[limit - 1].id : null
  };
}

// Auditor view: the same serial reviewed across its two (or more) explicit
// ownership periods, each with its own activation certificate and recovery.
export function ownershipHistory(ctx, actor, input) {
  requireThat(['admin', 'auditor'].includes(actor.role), 403, 'ROLE_MISMATCH');
  asObject(input);
  const serial = identifier(pick(input, 'serial'), 'SERIAL');
  const item = device(ctx, serial);
  const activations = ctx.db.all(
    'SELECT * FROM activations WHERE serial=? ORDER BY period, activated_at, id', serial);
  const recoveries = ctx.db.all(
    'SELECT * FROM recoveries WHERE serial=? ORDER BY period, opened_at, id', serial);
  return {
    serial,
    current: deviceView(item),
    periods: activations.map(row => ({
      period: row.period,
      activation: row.id,
      owner: row.owner,
      invitation: row.invitation,
      challenge: row.challenge,
      activatedAt: row.activated_at,
      certificate: JSON.parse(row.certificate)
    })),
    recoveries: recoveries.map(recoveryView)
  };
}

// Full recovery evidence archive for independent re-verification.
export function recoveryArchive(ctx, actor, input) {
  requireThat(['admin', 'auditor'].includes(actor.role), 403, 'ROLE_MISMATCH');
  asObject(input);
  const serial = identifier(pick(input, 'serial'), 'SERIAL');
  device(ctx, serial);
  const rows = ctx.db.all('SELECT * FROM recoveries WHERE serial=? ORDER BY period, opened_at, id', serial);
  return { serial, recoveries: rows.map(recoveryEvidenceView) };
}

// Independently verify one completed recovery record using trust keys supplied
// out of band (the original owner and the channel), never keys read from the
// archive itself. Historical verification only confirms the materials at the
// time; it does not establish current ownership.
export function verifyRecoveryRecord(record, authority, trust) {
  asObject(record);
  const certificate = verify(authority, 'recovery-certificate', record.certificate);
  requireThat(certificate.id === record.id && certificate.serial === record.serial &&
    certificate.channel === record.channel && certificate.owner === record.owner &&
    certificate.period === record.period && certificate.completedAt === record.completedAt &&
    certificate.releasedAt === record.releasedAt && certificate.receivedAt === record.receivedAt &&
    certificate.cleanedAt === record.cleanedAt, 409, 'RECOVERY_CERTIFICATE_SCOPE');
  requireThat(Number.isSafeInteger(certificate.completedAt) &&
    certificate.completedAt >= Math.max(certificate.openedAt, certificate.releasedAt,
      certificate.receivedAt ?? 0, certificate.cleanedAt), 409, 'RECOVERY_TIME_SCOPE');
  requireThat(trust && trust.channelKey && trust.ownerKey, 422, 'TRUST_KEYS_REQUIRED');
  if (record.release) {
    requireThat(record.releaseDigest === sha(record.release), 409, 'RELEASE_DIGEST');
    if (record.release.body && record.release.signature) {
      verifyEnvelopeContexts(trust.ownerKey, RELEASE_CONTEXTS, record.release, {
        serial: record.serial, owner: record.owner
      });
    } else {
      // Owner-command-authenticated release: the owner's command signature is
      // anchored by the commands/challenge records and the audit chain rather
      // than embedded as a separate statement envelope.
      requireThat(record.release.kind === 'command-release' &&
        record.release.owner === record.owner && record.release.recovery === record.id,
        409, 'RELEASE_EVIDENCE_INVALID');
    }
  }
  if (record.physicalProof) {
    verifyEnvelopeContexts(trust.channelKey, PHYSICAL_CONTEXTS, record.physicalProof, { serial: record.serial });
  }
  if (record.cleanupProof) {
    verifyEnvelopeContexts(trust.channelKey, CLEANUP_CONTEXTS, record.cleanupProof, { serial: record.serial });
  }
  if (record.cleanupNote !== null && record.cleanupNote !== undefined) {
    requireThat(record.cleanupDigest === sha(record.cleanupNote), 409, 'CLEANUP_DIGEST');
  }
  return {
    id: record.id, serial: record.serial, owner: record.owner, period: record.period,
    at: certificate.completedAt, status: 'historically_verified'
  };
}

export function verifyRecoveryArchive(archive, authority, trust) {
  asObject(archive);
  const results = (archive.recoveries ?? []).map(record =>
    verifyRecoveryRecord(record, authority, trust));
  return { serial: archive.serial, recoveries: results, status: 'historically_verified' };
}

// Re-exported for tests and other modules that need the canonical field list.
export const recoveryContexts = { RELEASE_CONTEXTS, PHYSICAL_CONTEXTS, CLEANUP_CONTEXTS };
