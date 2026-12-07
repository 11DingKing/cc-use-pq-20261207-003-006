import crypto from 'node:crypto';

export class DomainError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

export function requireThat(condition, status, code) {
  if (!condition) throw new DomainError(status, code);
}

export function fields(input, required, optional = []) {
  requireThat(input && typeof input === 'object' && !Array.isArray(input), 400, 'OBJECT_REQUIRED');
  const allowed = new Set([...required, ...optional]);
  for (const key of required) {
    requireThat(Object.hasOwn(input, key), 400, 'MISSING_' + key);
  }
  for (const key of Object.keys(input)) {
    requireThat(allowed.has(key), 400, 'UNKNOWN_' + key);
  }
  return input;
}

export function identifier(value, label = 'IDENTIFIER') {
  requireThat(typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u.test(value),
    422, 'INVALID_' + label);
  return value;
}

export function text(value, label, max = 120) {
  requireThat(typeof value === 'string' && value === value.trim() && value.length > 0 &&
    value.length <= max && !/[\u0000-\u001f\u007f]/u.test(value), 422, 'INVALID_' + label);
  return value;
}

export function integer(value, label, min = 0, max = Number.MAX_SAFE_INTEGER) {
  requireThat(Number.isSafeInteger(value) && value >= min && value <= max, 422, 'INVALID_' + label);
  return value;
}

export function digestValue(value) {
  requireThat(typeof value === 'string' && /^[a-f0-9]{64}$/u.test(value), 422, 'INVALID_DIGEST');
  return value;
}

export function secretValue(value) {
  requireThat(typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(value) &&
    Buffer.from(value, 'base64url').toString('base64url') === value, 422, 'INVALID_SECRET');
  return value;
}

export function uniqueIds(value, limit = 100) {
  requireThat(Array.isArray(value) && value.length > 0 && value.length <= limit, 422, 'INVALID_IDS');
  const ids = value.map(item => identifier(item));
  requireThat(new Set(ids).size === ids.length, 422, 'DUPLICATE_IDS');
  return ids;
}

export function canonical(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    requireThat(Number.isSafeInteger(value), 422, 'NON_INTEGER');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join(',') + ']';
  }
  requireThat(value && typeof value === 'object' &&
    [Object.prototype, null].includes(Object.getPrototypeOf(value)), 422, 'UNSERIALIZABLE');
  return '{' + Object.keys(value).sort().map(key =>
    JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}

export function sha(value) {
  return crypto.createHash('sha256').update(typeof value === 'string' ? value : canonical(value)).digest('hex');
}

export function randomId() {
  return crypto.randomBytes(16).toString('hex');
}

export function randomSecret() {
  return crypto.randomBytes(32).toString('base64url');
}

export function sameDigest(left, right) {
  return typeof left === 'string' && typeof right === 'string' &&
    /^[a-f0-9]{64}$/u.test(left) && /^[a-f0-9]{64}$/u.test(right) &&
    crypto.timingSafeEqual(Buffer.from(left, 'hex'), Buffer.from(right, 'hex'));
}
