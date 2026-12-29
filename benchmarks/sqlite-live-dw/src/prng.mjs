/**
 * Deterministic Mulberry32 PRNG for reproducible database seeding
 * and live SQLite benchmark workload generation.
 * Default seed for Module 22: 2026122904.
 */

export const DEFAULT_SEED = 2026122904;

export function createPrng(seed = DEFAULT_SEED) {
  let state = seed >>> 0;

  function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function int(min, max) {
    return Math.floor(next() * (max - min + 1)) + min;
  }

  function float(min, max, decimals = 2) {
    const val = min + next() * (max - min);
    const factor = 10 ** decimals;
    return Math.round(val * factor) / factor;
  }

  function pick(items) {
    return items[Math.floor(next() * items.length)];
  }

  function chance(probability) {
    return next() < probability;
  }

  return { next, int, float, pick, chance };
}
