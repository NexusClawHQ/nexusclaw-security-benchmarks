/**
 * Deterministic PRNG (SplitMix32 seeding + Mulberry32 core).
 * Zero external dependencies; reproduces identical sequences across runs.
 */

export const DEFAULT_SEED = 2026122906;

export class SeededPRNG {
  constructor(seed = DEFAULT_SEED) {
    this.seed = seed >>> 0;
    this.state = this.seed;
  }

  /** Returns float in [0, 1). */
  next() {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  /** Returns integer in [min, max] inclusive. */
  int(min, max) {
    return min + Math.floor(this.next() * (max - min + 1));
  }

  /** Returns true with probability p in [0, 1]. */
  chance(p) {
    return this.next() < p;
  }

  /** Picks one element uniformly from non-empty array. */
  pick(arr) {
    return arr[Math.floor(this.next() * arr.length)];
  }

  /** Picks item from [{ value, weight }] array. */
  weightedPick(items) {
    const total = items.reduce((acc, it) => acc + it.weight, 0);
    let r = this.next() * total;
    for (const item of items) {
      r -= item.weight;
      if (r <= 0) return item.value;
    }
    return items[items.length - 1].value;
  }

  /** Generates deterministic lowercase hex string of given byte length. */
  hex(bytes = 16) {
    let out = '';
    for (let i = 0; i < bytes; i++) {
      out += this.int(0, 255).toString(16).padStart(2, '0');
    }
    return out;
  }

  /** Returns a deterministic Fisher-Yates shuffled copy of array. */
  shuffle(arr) {
    const copy = arr.slice();
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(this.next() * (i + 1));
      const tmp = copy[i];
      copy[i] = copy[j];
      copy[j] = tmp;
    }
    return copy;
  }
}
