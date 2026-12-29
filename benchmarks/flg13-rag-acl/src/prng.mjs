/**
 * Deterministic Seeded PRNG (Mulberry32) for FLG-13 RAG Security Benchmark.
 * Zero external dependencies. Default seed: 2026122907.
 */

export const DEFAULT_SEED = 2026122907;

export function createPrng(seed = DEFAULT_SEED) {
  let state = (seed >>> 0) || 1;

  function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function int(min, max) {
    return min + Math.floor(next() * (max - min + 1));
  }

  function pick(arr) {
    if (!arr || arr.length === 0) {
      throw new Error('Cannot pick from empty array');
    }
    return arr[Math.floor(next() * arr.length)];
  }

  function sample(arr, k) {
    const copy = arr.slice();
    const count = Math.min(k, copy.length);
    for (let i = 0; i < count; i++) {
      const j = i + Math.floor(next() * (copy.length - i));
      const tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    return copy.slice(0, count);
  }

  function shuffle(arr) {
    const copy = arr.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(next() * (i + 1));
      const tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    return copy;
  }

  function chance(prob) {
    return next() < prob;
  }

  return { seed: seed >>> 0, next, int, pick, sample, shuffle, chance };
}

export function deriveSeed(baseSeed, saltString) {
  let h = (baseSeed >>> 0) ^ 0x811c9dc5;
  for (let i = 0; i < saltString.length; i++) {
    h ^= saltString.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}
