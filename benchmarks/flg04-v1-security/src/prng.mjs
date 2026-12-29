/**
 * Deterministic seeded PRNG (Mulberry32) for 100% reproducible benchmark datasets.
 * Zero external dependencies.
 */
export function createSeededRng(seed = 20261229) {
  let state = seed >>> 0;

  function next() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function int(min, maxInclusive) {
    return Math.floor(next() * (maxInclusive - min + 1)) + min;
  }

  function pick(list) {
    return list[int(0, list.length - 1)];
  }

  function digits(length) {
    let out = '';
    for (let i = 0; i < length; i++) {
      out += String(int(0, 9));
    }
    return out;
  }

  function chance(prob) {
    return next() < prob;
  }

  function shuffle(array) {
    const copy = [...array];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = int(0, i);
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  }

  return { next, int, pick, digits, chance, shuffle };
}
