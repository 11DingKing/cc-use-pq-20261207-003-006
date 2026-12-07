import crypto from 'node:crypto';
import { canonical, fields, requireThat } from './format.js';

export function publicKey(value) {
  requireThat(typeof value === 'string' && value.length <= 128 &&
    /^[A-Za-z0-9_-]+$/u.test(value), 422, 'INVALID_PUBLIC_KEY');
  let result;
  try {
    result = crypto.createPublicKey({key: Buffer.from(value, 'base64url'), type:'spki', format:'der'});
  } catch {
    requireThat(false, 422, 'INVALID_PUBLIC_KEY');
  }
  const normalized = result.export({type:'spki', format:'der'}).toString('base64url');
  requireThat(result.asymmetricKeyType === 'ed25519' && normalized === value, 422, 'INVALID_PUBLIC_KEY');
  return result;
}

export function material(key) {
  const pub = key.type === 'public' ? key : crypto.createPublicKey(key);
  requireThat(pub.asymmetricKeyType === 'ed25519', 422, 'INVALID_PUBLIC_KEY');
  return pub.export({type:'spki', format:'der'}).toString('base64url');
}

function message(context, body) {
  return Buffer.from('harbor/v1/' + context + '\n' + canonical(body), 'utf8');
}

export function sign(key, context, body) {
  return {body, signature: crypto.sign(null, message(context, body), key).toString('base64url')};
}

export function verify(key, context, envelope) {
  fields(envelope, ['body','signature']);
  const signature = envelope.signature;
  requireThat(typeof signature === 'string' && /^[A-Za-z0-9_-]{86}$/u.test(signature),
    422, 'INVALID_SIGNATURE');
  const bytes = Buffer.from(signature, 'base64url');
  requireThat(bytes.toString('base64url') === signature &&
    crypto.verify(null, message(context, envelope.body), publicKey(key), bytes),
    403, 'SIGNATURE_NOT_VERIFIED');
  return envelope.body;
}

export function verifyBinding(key, context, envelope, body) {
  const actual = verify(key, context, envelope);
  requireThat(canonical(actual) === canonical(body), 403, 'SIGNATURE_SCOPE');
}

export function keypair() {
  const {privateKey, publicKey: pub} = crypto.generateKeyPairSync('ed25519');
  return {privateKey, publicKey: material(pub)};
}

export function loadPrivate(pem) {
  const key = crypto.createPrivateKey(pem);
  requireThat(key.asymmetricKeyType === 'ed25519', 422, 'INVALID_PRIVATE_KEY');
  return key;
}
