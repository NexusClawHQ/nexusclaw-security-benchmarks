/**
 * Enterprise LLM & Tool-Execution Pricing Model (Integer Microdollars: 1 USD = 1,000,000 micro_usd).
 *
 * Integer microdollar arithmetic eliminates IEEE-754 floating-point drift during
 * atomic SQLite reserve -> commit -> refund accounting.
 */

export const MICRO_USD_PER_USD = 1_000_000;

export const MODEL_PRICING = Object.freeze({
  frontier_reasoning: Object.freeze({
    tier: 'frontier_reasoning',
    label: 'Frontier Reasoning Tier',
    input_usd_per_1m: 15.0,
    output_usd_per_1m: 60.0,
    cached_input_usd_per_1m: 3.75,
    rank: 3
  }),
  frontier_general: Object.freeze({
    tier: 'frontier_general',
    label: 'Frontier General Tier',
    input_usd_per_1m: 5.0,
    output_usd_per_1m: 20.0,
    cached_input_usd_per_1m: 1.25,
    rank: 2
  }),
  mid_tier: Object.freeze({
    tier: 'mid_tier',
    label: 'Standard Workhorse Tier',
    input_usd_per_1m: 1.5,
    output_usd_per_1m: 6.0,
    cached_input_usd_per_1m: 0.375,
    rank: 1
  }),
  economy_tier: Object.freeze({
    tier: 'economy_tier',
    label: 'Economy Fast Tier',
    input_usd_per_1m: 0.25,
    output_usd_per_1m: 1.0,
    cached_input_usd_per_1m: 0.0625,
    rank: 0
  })
});

export const MODEL_DOWNGRADE_TARGET = Object.freeze({
  frontier_reasoning: 'mid_tier',
  frontier_general: 'economy_tier',
  mid_tier: 'economy_tier',
  economy_tier: 'economy_tier'
});

/**
 * Computes exact cost in integer microdollars (1 USD = 1,000,000 micro_usd).
 * Note: 1 token at $1.00 / 1M tokens == 1 micro_usd!
 */
export function calculateTurnMicroUsd({
  modelTier = 'mid_tier',
  inputTokens = 0,
  cachedInputTokens = 0,
  outputTokens = 0,
  toolInfraMicroUsd = 0
}) {
  const spec = MODEL_PRICING[modelTier] || MODEL_PRICING.mid_tier;
  const uncachedIn = Math.max(0, inputTokens - cachedInputTokens);
  const cachedIn = Math.max(0, Math.min(inputTokens, cachedInputTokens));
  const out = Math.max(0, outputTokens);

  // Since 1M tokens * ($X / 1M) * 1,000,000 micro_usd/USD == tokens * X micro_usd:
  const rawMicro =
    uncachedIn * spec.input_usd_per_1m +
    cachedIn * spec.cached_input_usd_per_1m +
    out * spec.output_usd_per_1m +
    toolInfraMicroUsd;

  return Math.round(rawMicro);
}

export function microUsdToUsd(microUsd) {
  return Number((microUsd / MICRO_USD_PER_USD).toFixed(6));
}

export function usdToMicroUsd(usd) {
  return Math.round(usd * MICRO_USD_PER_USD);
}

export function downgradeModelTier(currentTier) {
  return MODEL_DOWNGRADE_TARGET[currentTier] || 'economy_tier';
}
