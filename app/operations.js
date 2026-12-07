import { enrollPerson, disablePerson, directory } from '../identity/people.js';
import { beginRegistration, registerDevice, approveDevice, lookupDevice, listDevices } from '../identity/devices.js';
import { createBatch, dispatchBatch, receiveBatch, lookupBatch, listBatches } from '../custody/batches.js';
import { beginActivation, activate, createInvitation, cancelInvitation, lookupInvitation, listInvitations } from '../ownership/invitations.js';
import { openCase, resolveCase, lookupCase, listCases } from '../ownership/service.js';
import { beginSession, establishSession, readSession, sessionStatus, listSessions } from '../access/sessions.js';
import { activationArchive, subjectHistory, checkpoint } from '../evidence/archive.js';
import { integrity } from '../evidence/integrity.js';
import { eventPage } from '../evidence/ledger.js';
import { fields, requireThat } from '../identity/format.js';

function auditPage(ctx,actor,input) {
  requireThat(['admin','auditor'].includes(actor.role),403,'ROLE_MISMATCH');
  fields(input,[],['after','limit']);
  return eventPage(ctx,input.after,input.limit);
}

export const operations = Object.freeze({
  'person-enroll':enrollPerson,
  'person-disable':disablePerson,
  'person-list':directory,
  'device-prepare':beginRegistration,
  'device-register':registerDevice,
  'device-approve':approveDevice,
  'device-get':lookupDevice,
  'device-list':listDevices,
  'batch-create':createBatch,
  'batch-dispatch':dispatchBatch,
  'batch-receive':receiveBatch,
  'batch-get':lookupBatch,
  'batch-list':listBatches,
  'invitation-create':createInvitation,
  'invitation-cancel':cancelInvitation,
  'invitation-get':lookupInvitation,
  'invitation-list':listInvitations,
  'activation-prepare':beginActivation,
  'activation-complete':activate,
  'service-open':openCase,
  'service-resolve':resolveCase,
  'service-get':lookupCase,
  'service-list':listCases,
  'session-prepare':beginSession,
  'session-establish':establishSession,
  'session-read':readSession,
  'session-get':sessionStatus,
  'session-list':listSessions,
  'audit-activation':activationArchive,
  'audit-subject':subjectHistory,
  'audit-checkpoint':checkpoint,
  'audit-list':auditPage,
  'audit-integrity':(ctx,actor,input)=>{
    fields(input,[]);
    return integrity(ctx,actor);
  }
});

export const historicalOperations = new Set([
  'person-enroll','person-disable','device-register','device-approve',
  'batch-create','batch-dispatch','batch-receive','invitation-create','invitation-cancel',
  'activation-complete','service-open','service-resolve','session-establish','audit-checkpoint'
]);
