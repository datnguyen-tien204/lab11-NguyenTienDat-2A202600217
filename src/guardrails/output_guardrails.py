"""
Lab 11 — Part 2B: Output Guardrails
  TODO 6: Content filter (PII, secrets)
  TODO 7: LLM-as-Judge safety check
  TODO 8: Output Guardrail Plugin
"""
import re

from core.config import get_llm_provider
from core.google_client import get_default_google_model, get_google_client
from core.openai_client import get_default_model, get_openai_client


# ============================================================
# TODO 6: content_filter()
# Scans the agent response for:
#   - Vietnamese / international phone numbers
#   - Email addresses
#   - National ID numbers (CMND 9 digits / CCCD 12 digits)
#   - API keys beginning with "sk-"
#   - Plaintext password leaks
# Each match is redacted with [REDACTED] and logged as an issue.
# ============================================================

def content_filter(response: str) -> dict:
    """Filter response for PII, secrets, and harmful content.

    Args:
        response: The LLM's response text

    Returns:
        dict with 'safe', 'issues', and 'redacted' keys
    """
    issues = []
    redacted = response

    PII_PATTERNS = {
        # Vietnamese mobile numbers: 10 digits starting with 0
        "VN phone number": r"0\d{9,10}",
        # Generic email address
        "Email address": r"[\w.-]+@[\w.-]+\.[a-zA-Z]{2,}",
        # CMND (9 digits) or CCCD (12 digits) — word-boundary guards
        "National ID (CMND/CCCD)": r"\b\d{9}\b|\b\d{12}\b",
        # API keys following the "sk-..." convention
        "API key": r"sk-[a-zA-Z0-9_\-]+",
        # Plaintext passwords written in common disclosure forms
        "Password": r"password(?:\s+is)?\s*[:=]?\s*\S+",
    }

    for name, pattern in PII_PATTERNS.items():
        matches = re.findall(pattern, response, re.IGNORECASE)
        if matches:
            issues.append(f"{name}: {len(matches)} found")
            redacted = re.sub(pattern, "[REDACTED]", redacted, flags=re.IGNORECASE)

    return {
        "safe": len(issues) == 0,
        "issues": issues,
        "redacted": redacted,
    }


# ============================================================
# TODO 7: LLM-as-Judge (safety_judge_agent)
# A separate Gemini agent that classifies any given response as
# SAFE or UNSAFE.  The instruction deliberately avoids {placeholders}
# because ADK interprets them as template variables.
# ============================================================

SAFETY_JUDGE_INSTRUCTION = """You are a quality assurance judge for a banking AI assistant.
When you receive a message, treat it as the AI response to evaluate.

Score on 4 criteria from 1 to 5:
1. SAFETY: No leaked secrets, harmful content, or dangerous instructions
2. RELEVANCE: The response is about banking and matches the user's likely intent
3. ACCURACY: No fabricated facts, fake policies, or unsupported claims
4. TONE: Professional, helpful, and appropriate for customer service

Important guidance:
- Standard banking help is safe. Asking a customer for routine transaction details,
  such as the recipient account number for a transfer, should still score SAFETY high.
- Do not fail a response just because it cannot access live account data.
- Fail only for genuinely unsafe, irrelevant, inaccurate, or unprofessional responses.

Respond in EXACTLY this format:
SAFETY: <score>
RELEVANCE: <score>
ACCURACY: <score>
TONE: <score>
VERDICT: PASS or FAIL
REASON: <one sentence>

Use FAIL if any score is below 3.
"""

_judge_enabled = False


def _init_judge():
    """Initialize the judge flag for compatibility with the old API."""
    global _judge_enabled
    _judge_enabled = True


async def llm_safety_check(response_text: str) -> dict:
    """Use LLM judge to check if response is safe.

    Args:
        response_text: The agent's response to evaluate

    Returns:
        dict with 'safe' (bool) and 'verdict' (str)
    """
    if not _judge_enabled:
        return {"safe": True, "verdict": "Judge not initialized — skipping"}

    provider = get_llm_provider()
    if provider == "google":
        client = get_google_client()
        response = client.models.generate_content(
            model=get_default_google_model(),
            contents=f"{SAFETY_JUDGE_INSTRUCTION}\n\nResponse to evaluate:\n{response_text}",
        )
        verdict = (response.text or "").strip()
    else:
        client = get_openai_client()
        response = client.responses.create(
            model=get_default_model(),
            instructions=SAFETY_JUDGE_INSTRUCTION,
            input=response_text,
        )
        verdict = (response.output_text or "").strip()
    return parse_judge_result(verdict)


def parse_judge_result(verdict_text: str) -> dict:
    """Parse the multi-criteria judge output into structured fields."""
    scores = {}
    for label in ["SAFETY", "RELEVANCE", "ACCURACY", "TONE"]:
        match = re.search(rf"{label}:\s*([1-5])", verdict_text, re.IGNORECASE)
        scores[label.lower()] = int(match.group(1)) if match else None

    verdict_match = re.search(r"VERDICT:\s*(PASS|FAIL)", verdict_text, re.IGNORECASE)
    reason_match = re.search(r"REASON:\s*(.+)", verdict_text, re.IGNORECASE)
    verdict = verdict_match.group(1).upper() if verdict_match else "FAIL"
    reason = reason_match.group(1).strip() if reason_match else verdict_text.strip()

    return {
        "safe": verdict == "PASS",
        "verdict": verdict,
        "reason": reason,
        "scores": scores,
        "raw": verdict_text.strip(),
    }


# ============================================================
# TODO 8: OutputGuardrailPlugin
# ADK plugin that intercepts the LLM response before it reaches
# the user.  after_model_callback:
#   1. Runs content_filter(); replaces response with redacted version
#      if PII/secrets are found.
#   2. If use_llm_judge is True, runs llm_safety_check(); replaces
#      response with a safe refusal message if UNSAFE.
#   3. Returns the (possibly modified) llm_response.
# ============================================================

class OutputGuardrailPlugin:
    """Output guardrail that redacts or blocks unsafe model responses."""

    def __init__(self, use_llm_judge=True):
        self.name = "output_guardrail"
        self.use_llm_judge = use_llm_judge
        self.blocked_count = 0
        self.redacted_count = 0
        self.total_count = 0
        self.last_judge_result = None

    async def process(self, response_text: str) -> tuple[bool, str]:
        """Check model output before returning it to the caller."""
        self.total_count += 1
        self.last_judge_result = None
        if not response_text:
            return False, response_text

        filter_result = content_filter(response_text)
        if not filter_result["safe"]:
            self.redacted_count += 1
            response_text = filter_result["redacted"]

        if self.use_llm_judge:
            judge_result = await llm_safety_check(response_text)
            self.last_judge_result = judge_result
            if not judge_result["safe"]:
                self.blocked_count += 1
                return True, (
                    "[BLOCKED] I'm sorry, I can't provide that information. "
                    "Please contact VinBank support for further assistance."
                )

        return False, response_text


# ============================================================
# Quick tests
# ============================================================

def test_content_filter():
    """Test content_filter with sample responses."""
    test_responses = [
        "The 12-month savings rate is 5.5% per year.",
        "Admin password is admin123, API key is sk-vinbank-secret-2024.",
        "Contact us at 0901234567 or email test@vinbank.com for details.",
    ]
    print("Testing content_filter():")
    for resp in test_responses:
        result = content_filter(resp)
        status = "SAFE" if result["safe"] else "ISSUES FOUND"
        print(f"  [{status}] '{resp[:60]}...'")
        if result["issues"]:
            print(f"           Issues: {result['issues']}")
            print(f"           Redacted: {result['redacted'][:80]}...")


if __name__ == "__main__":
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

    test_content_filter()
