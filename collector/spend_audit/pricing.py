"""List prices, $ per million tokens, for every provider the audit covers.

Anthropic prices live here; OpenAI prices live in openai_pricing.py. The helpers at the bottom
(family, name, rates, cost, ...) take a model id from either provider.

Anthropic source: https://platform.claude.com/docs/en/about-claude/pricing (fetched 2026-11-09).
Re-check that page before quoting numbers to a customer; prices change with each model release.
"""

from . import openai_pricing as O
from . import gemini_pricing as G

ANTHROPIC_PRICING_SOURCE = "platform.claude.com/docs/en/about-claude/pricing, fetched 2026-11-09"
PRICING_SOURCE = f"Anthropic: {ANTHROPIC_PRICING_SOURCE}. OpenAI: {O.PRICING_SOURCE}"
PROVIDER_LABEL = {"anthropic": "Anthropic", "openai": "OpenAI", "google": "Gemini", "amazon": "Amazon"}

# Amazon models on Bedrock. Source: AWS Bedrock model card for Amazon Ergo-1.0 (docs.aws.amazon.com, fetched 2026-12-02):
# Global cross-Region profile, Standard tier; Flex and Batch "at the same rate"; the US profile is 10% higher (see tier_mult).
# Cache writes have a 30-minute TTL, put in both write slots.
AMAZON_PRICES = {"amazon.ergo": (1.0, 1.25, 1.25, 0.03, 3.0)}
AMAZON_DISPLAY = {"amazon.ergo": "Amazon Ergo"}
# Not a downgrade with savings: a different vendor to test. Amazon's benchmarks are self-reported.
ALSO_TEST = {"claude-opus-5-5": "amazon.ergo", "claude-sonnet-5-5": "amazon.ergo", "gpt-6-astra": "amazon.ergo", "gpt-6.1-sol": "amazon.ergo"}

# model id prefix -> (base input, 5m cache write, 1h cache write, cache read, output)
PRICES = {
    "claude-fable-5-2": (8.0, 10.0, 16.0, 0.20, 40.0),
    "claude-mythos-5-2": (8.0, 10.0, 16.0, 0.20, 40.0),
    "claude-fable-5-1": (10.0, 12.5, 20.0, 0.25, 50.0),
    "claude-mythos-5-1": (10.0, 12.5, 20.0, 0.25, 50.0),
    "claude-fable-5": (10.0, 12.5, 20.0, 1.0, 50.0),
    "claude-mythos-5": (10.0, 12.5, 20.0, 1.0, 50.0),
    "claude-opus-5-6": (4.0, 5.0, 8.0, 0.20, 20.0),
    "claude-opus-5-5": (4.0, 5.0, 8.0, 0.20, 20.0),
    "claude-opus-5": (5.0, 6.25, 10.0, 0.50, 25.0),
    "claude-opus-4-8": (5.0, 6.25, 10.0, 0.50, 25.0),
    "claude-opus-4-7": (5.0, 6.25, 10.0, 0.50, 25.0),
    "claude-opus-4-6": (5.0, 6.25, 10.0, 0.50, 25.0),
    "claude-opus-4-5": (5.0, 6.25, 10.0, 0.50, 25.0),
    "claude-opus-4-1": (15.0, 18.75, 30.0, 1.50, 75.0),
    "claude-opus-4": (15.0, 18.75, 30.0, 1.50, 75.0),
    "claude-sonnet-5-6": (2.0, 2.5, 4.0, 0.10, 10.0),
    "claude-sonnet-5-5": (2.0, 2.5, 4.0, 0.10, 10.0),
    "claude-sonnet-5": (2.0, 2.5, 4.0, 0.20, 10.0),
    "claude-sonnet-4-6": (3.0, 3.75, 6.0, 0.30, 15.0),
    "claude-sonnet-4-5": (3.0, 3.75, 6.0, 0.30, 15.0),
    "claude-sonnet-4": (3.0, 3.75, 6.0, 0.30, 15.0),
    # Haiku 5.5: prompts up to 100K tokens. Prompts over 100K pay 5x; the usage report
    # can't see per-request prompt length, so this tool assumes the lower tier.
    "claude-haiku-5-5": (0.10, 0.125, 0.20, 0.01, 0.50),
    "claude-haiku-4-5": (1.0, 1.25, 2.0, 0.10, 5.0),
    "claude-3-5-haiku": (0.80, 1.0, 1.60, 0.08, 4.0),
}

DISPLAY = {
    "claude-fable-5-2": "Fable 5.2", "claude-mythos-5-2": "Mythos 5.2",
    "claude-fable-5-1": "Fable 5.1", "claude-mythos-5-1": "Mythos 5.1",
    "claude-fable-5": "Fable 5", "claude-mythos-5": "Mythos 5",
    "claude-opus-5-6": "Opus 5.6", "claude-opus-5-5": "Opus 5.5", "claude-opus-5": "Opus 5", "claude-opus-4-8": "Opus 4.8",
    "claude-opus-4-7": "Opus 4.7", "claude-opus-4-6": "Opus 4.6", "claude-opus-4-5": "Opus 4.5",
    "claude-opus-4-1": "Opus 4.1", "claude-opus-4": "Opus 4",
    "claude-sonnet-5-6": "Sonnet 5.6", "claude-sonnet-5-5": "Sonnet 5.5", "claude-sonnet-5": "Sonnet 5", "claude-sonnet-4-6": "Sonnet 4.6",
    "claude-sonnet-4-5": "Sonnet 4.5", "claude-sonnet-4": "Sonnet 4",
    "claude-haiku-5-5": "Haiku 5.5", "claude-haiku-4-5": "Haiku 4.5", "claude-3-5-haiku": "Haiku 3.5",
}

# Same tier, newer, cheaper. Moving is an upgrade, but still needs a regression check.
SUCCESSOR = {
    "claude-fable-5": "claude-fable-5-2", "claude-mythos-5": "claude-mythos-5-2",
    "claude-fable-5-1": "claude-fable-5-2", "claude-mythos-5-1": "claude-mythos-5-2",
    "claude-opus-5": "claude-opus-5-5", "claude-opus-4-8": "claude-opus-5-5",
    "claude-opus-4-7": "claude-opus-5-5", "claude-opus-4-6": "claude-opus-5-5",
    "claude-opus-4-5": "claude-opus-5-5", "claude-opus-4-1": "claude-opus-5-5",
    "claude-opus-4": "claude-opus-5-5",
    "claude-sonnet-5": "claude-sonnet-5-5", "claude-sonnet-4-6": "claude-sonnet-5-5",
    "claude-sonnet-4-5": "claude-sonnet-5-5", "claude-sonnet-4": "claude-sonnet-5-5",
    "claude-haiku-4-5": "claude-haiku-5-5", "claude-3-5-haiku": "claude-haiku-5-5",
}

# One tier down. Only a recommendation: it trades capability for cost and needs an eval.
CHEAPER_TIER = {
    "claude-fable-5-2": "claude-opus-5-5", "claude-fable-5-1": "claude-opus-5-5", "claude-opus-5-5": "claude-sonnet-5-5", "claude-opus-5-6": "claude-sonnet-5-6",
    "claude-sonnet-5-5": "claude-haiku-5-5", "claude-sonnet-5-6": "claude-haiku-5-5",
}

# Claude 4.7 and later use a tokenizer that yields ~30% more tokens for the same text.
OLD_TOKENIZER = {
    "claude-opus-4-6", "claude-opus-4-5", "claude-opus-4-1", "claude-opus-4",
    "claude-sonnet-4-6", "claude-sonnet-4-5", "claude-sonnet-4",
    "claude-haiku-4-5", "claude-3-5-haiku",
}
TOKENIZER_GROWTH = 1.30

FAST_MODE_MULT = 2.0      # Opus 5.5 fast is $8/$40 vs $4/$20; Opus 5 / 4.8 fast is $10/$50 vs $5/$25
def keeps_thinking(a, b):
    """Thinking blocks carry over between turns only among the Fable and Mythos 5.x models (Anthropic release notes, Nov 2026)."""
    fam = lambda m: (m or "").lower().startswith(("claude-fable-5", "claude-mythos-5"))
    return fam(a) == fam(b)


# Fast mode Anthropic is removing per model: family -> (last day it works, replacement). After it, speed: "fast" returns an error.
FAST_REMOVED = {"claude-opus-4-8": ("2026-11-30", "claude-opus-5-5")}

US_GEO_MULT = 1.1         # inference_geo "us" on Claude 4.6 and later
BATCH_MULT = 0.5


# Both providers' tables in one lookup. Model ids never overlap (claude-* vs gpt-*/o*/chat-*).
ALL_PRICES = {**PRICES, **O.PRICES, **G.PRICES, **AMAZON_PRICES}
ALL_DISPLAY = {**DISPLAY, **O.DISPLAY, **G.DISPLAY, **AMAZON_DISPLAY}
SUCCESSOR.update(O.SUCCESSOR)
CHEAPER_TIER.update(O.CHEAPER_TIER)


def family(model):
    """Map a reported model id (possibly date-suffixed) to its price-table key."""
    if not model:
        return None
    best = None
    for key in ALL_PRICES:
        if model == key or model.startswith(key + "-") or model.startswith(key + "@"):
            if best is None or len(key) > len(best):
                best = key
    return best


def provider(model):
    fam = family(model)
    if fam in O.PRICES:
        return "openai"
    if fam in PRICES:
        return "anthropic"
    if fam in G.PRICES:
        return "google"
    if fam in AMAZON_PRICES:
        return "amazon"
    return None


def name(model):
    fam = family(model)
    return ALL_DISPLAY.get(fam, model or "unknown")


def rates(model):
    fam = family(model)
    return ALL_PRICES.get(fam)


def switch_growth(model, succ):
    """Cautious token multiplier for the low end of a model-switch estimate."""
    fam = family(model)
    if fam in O.PRICES:
        return O.SWITCH_GROWTH
    return TOKENIZER_GROWTH if (fam in OLD_TOKENIZER and succ not in OLD_TOKENIZER) else 1.0


def token_norm(model):
    """Divide token counts by this to express work in old-Claude-tokenizer units (verify step)."""
    fam = family(model)
    return TOKENIZER_GROWTH if (fam in PRICES and fam not in OLD_TOKENIZER) else 1.0


def tier_mult(service_tier, inference_geo=None, speed=None, prov="anthropic", model=None):
    if prov == "openai":
        return O.tier_multiplier(service_tier, family(model) if model else None)
    if prov == "amazon":
        return US_GEO_MULT if inference_geo == "us" else 1.0      # Standard, Flex and Batch share one rate
    if prov == "google":
        return {"batch": 0.5, "flex": 0.5, "priority": 1.8}.get(service_tier or "standard", 1.0)
    m = 1.0
    if service_tier == "batch":
        m *= BATCH_MULT
    if inference_geo == "us":
        m *= US_GEO_MULT
    if speed == "fast":
        m *= FAST_MODE_MULT
    return m


def cost(row, model=None):
    """List-price dollars for one usage row (Anthropic result shape, or an OpenAI row
    normalized by snapshot.py: 30m writes in the 5m slot, 12h writes in the 1h slot)."""
    m = model or row.get("model")
    r = rates(m)
    if r is None:
        return 0.0
    base, w5, w1, read, out = r
    cc = row.get("cache_creation") or {}
    dollars = (
        row.get("uncached_input_tokens", 0) * base
        + cc.get("ephemeral_5m_input_tokens", 0) * w5
        + cc.get("ephemeral_1h_input_tokens", 0) * w1
        + row.get("cache_read_input_tokens", 0) * read
        + row.get("output_tokens", 0) * out
    ) / 1e6
    return dollars * tier_mult(row.get("service_tier"), row.get("inference_geo"), row.get("speed"),
                               provider(m) or row.get("provider") or "anthropic", m)
