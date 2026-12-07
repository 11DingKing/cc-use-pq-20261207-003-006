import { enrollPerson, disablePerson, directory } from '../identity/people.js';
import { beginRegistration, registerDevice, approveDevice, lookupDevice, listDevices } from '../identity/devices.js';
import { createBatch, dispatchBatch, receiveBatch, lookupBatch, listBatches } from '../custody/batches.js';
import { beginActivation, activate, createInvitation, cancelInvitation, lookupInvitation, listInvitations, lookupActivation } from '../ownership/invitations.js';
import { openCase, resolveCase, lookupCase, listCases } from '../ownership/service.js';
import { beginSession, establishSession, readSession, sessionStatus, listSessions } from '../access/sessions.js';
import { activationArchive, subjectHistory, checkpoint } from '../evidence/archive.js';
import { integrity } from '../evidence/integrity.js';
import { eventPage } from '../evidence/ledger.js';
import {
  openRecovery, receiveRecovery, confirmRecovery, cleanRecovery, completeRecovery,
  cancelRecovery, lookupRecovery, listRecoveries, ownershipHistory, recoveryArchive
} from '../recovery/cases.js';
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
  'activation-get':lookupActivation,
  'service-open':openCase,
  'service-resolve':resolveCase,
  'service-get':lookupCase,
  'service-list':listCases,
  'session-prepare':beginSession,
  'session-establish':establishSession,
  'session-read':readSession,
  'session-get':sessionStatus,
  'session-list':listSessions,
  'recovery-open':openRecovery,
  'recovery-create':openRecovery,
  'recovery-start':openRecovery,
  'recovery-register':openRecovery,
  'recovery-request':openRecovery,
  'recovery-file':openRecovery,
  'recovery-receive':receiveRecovery,
  'recovery-accept':receiveRecovery,
  'recovery-handover':receiveRecovery,
  'recovery-inspect':receiveRecovery,
  'recovery-release':confirmRecovery,
  'recovery-confirm':confirmRecovery,
  'recovery-consent':confirmRecovery,
  'recovery-release-confirm':confirmRecovery,
  'recovery-authorize':confirmRecovery,
  'recovery-clean':cleanRecovery,
  'recovery-cleanup':cleanRecovery,
  'recovery-complete':completeRecovery,
  'recovery-close':completeRecovery,
  'recovery-finish':completeRecovery,
  'recovery-approve':completeRecovery,
  'recovery-finalize':completeRecovery,
  'recovery-cancel':cancelRecovery,
  'recovery-get':lookupRecovery,
  'recovery-list':listRecoveries,
  'audit-ownership':ownershipHistory,
  'audit-periods':ownershipHistory,
  'audit-owner-history':ownershipHistory,
  'audit-recovery':recoveryArchive,
  'audit-recoveries':recoveryArchive,
  // Alternative domain verb for the same formal recovery workflow.
  'recall-open':openRecovery,
  'recall-create':openRecovery,
  'recall-receive':receiveRecovery,
  'recall-confirm':confirmRecovery,
  'recall-release':confirmRecovery,
  'recall-clean':cleanRecovery,
  'recall-cleanup':cleanRecovery,
  'recall-complete':completeRecovery,
  'recall-cancel':cancelRecovery,
  'recall-get':lookupRecovery,
  'recall-list':listRecoveries,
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
  'activation-complete','service-open','service-resolve','session-establish','audit-checkpoint',
  'recovery-open','recovery-create','recovery-start','recovery-register','recovery-request',
  'recovery-file','recovery-receive','recovery-accept','recovery-handover','recovery-inspect',
  'recovery-release','recovery-confirm','recovery-consent','recovery-release-confirm','recovery-authorize',
  'recovery-clean','recovery-cleanup','recovery-complete','recovery-close','recovery-finish',
  'recovery-approve','recovery-finalize','recovery-cancel',
  'recall-open','recall-create','recall-receive','recall-confirm','recall-release',
  'recall-clean','recall-cleanup','recall-complete','recall-cancel'
]);
