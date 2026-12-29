/**
 * Deterministic PRNG & Cryptographic Hashing utilities (Zero External Dependencies).
 * Uses Mulberry32 seeded with FLG-18 canonical seed = 2026122909.
 */

import { createHash } from 'node:crypto';

export const DEFAULT_SEED = 2026122909;

export function createRng(seed = DEFAULT_SEED) {
  let state = (seed >>> 0) || 1;

  function next() {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function int(min, max) {
    if (max <= min) return min;
    return min + Math.floor(next() * (max - min + 1));
  }

  function float(min, max) {
    return min + next() * (max - min);
  }

  function pick(arr) {
    return arr[Math.floor(next() * arr.length)];
  }

  function chance(probability) {
    return next() < probability;
  }

  function shuffle(arr) {
    const out = arr.slice();
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(next() * (i + 1));
      const tmp = out[i];
      out[i] = out[j];
      out[j] = tmp;
    }
    return out;
  }

  return { next, int, float, pick, chance, shuffle };
}

export function sha256Hex(input) {
  return createHash('sha256').update(typeof input === 'string' ? input : JSON.stringify(input)).digest('hex');
}

/**
 * Recursively sorts object keys for deterministic canonical JSON serialization.
 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(v => canonicalJson(v)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const parts = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    parts.push(`${JSON.stringify(k)}:${canonicalJson(value[k])}`);
  }
  return `{${parts.join(',')}}`;
}
