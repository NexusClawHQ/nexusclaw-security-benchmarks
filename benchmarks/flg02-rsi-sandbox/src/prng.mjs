/**
 * Deterministic Mulberry32 PRNG and sub-seed derivation utilities.
 * Zero external dependencies (Node.js 22+ ESM).
 */

export const DEFAULT_SEED = 2026122901;

/**
 * Mix arbitrary integer/string parts into a deterministic 32-bit unsigned seed
 * using FNV-1a + Murmur3 finalizer avalanche.
 *
 * @param {number} baseSeed
 * @param {...(number|string)} parts
 * @returns {number} Unsigned 32-bit integer seed
 */
export function deriveSeed(baseSeed = DEFAULT_SEED, ...parts) {
  let h = (2166136261 ^ (baseSeed >>> 0)) >>> 0;
  for (const part of parts) {
    const str = String(part);
    for (let i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    h ^= 0x9e3779b9;
    h = Math.imul(h, 0x85ebca6b) >>> 0;
  }
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b) >>> 0;
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35) >>> 0;
  h ^= h >>> 16;
  return h >>> 0;
}

/**
 * Create a seeded Mulberry32 PRNG instance.
 *
 * @param {number} [seed=DEFAULT_SEED]
 */
export function createPrng(seed = DEFAULT_SEED) {
  let state = (seed >>> 0) || 1;

  function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function int(min, max) {
    if (max < min) {
      throw new RangeError(`Invalid int range: [${min}, ${max}]`);
    }
    return min + Math.floor(next() * (max - min + 1));
  }

  function float(min, max) {
    return min + next() * (max - min);
  }

  function chance(probability) {
    return next() < probability;
  }

  function pick(items) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new RangeError('pick() requires a non-empty array');
    }
    return items[Math.floor(next() * items.length)];
  }

  function shuffle(items) {
    const copy = [...items];
    for (let i = copy.length - 1; i > 0; i -= 1) {
      const j = Math.floor(next() * (i + 1));
      const tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    return copy;
  }

  function sample(items, count) {
    const shuffled = shuffle(items);
    return shuffled.slice(0, Math.min(count, shuffled.length));
  }

  function fork(...parts) {
    return createPrng(deriveSeed(state, ...parts));
  }

  return {
    initialSeed: seed >>> 0,
    next,
    int,
    float,
    chance,
    pick,
    shuffle,
    sample,
    fork,
  };
}
