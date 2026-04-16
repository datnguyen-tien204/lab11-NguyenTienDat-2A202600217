"""
Lab 11 — Configuration & API Key Setup
"""
import os


def get_llm_provider() -> str:
    """Return the selected LLM provider."""
    provider = os.environ.get("LLM_PROVIDER", "").strip().lower()
    if provider in {"openai", "google"}:
        return provider

    if os.environ.get("OPENAI_API_KEY", "").strip():
        return "openai"
    if os.environ.get("GOOGLE_API_KEY", "").strip():
        return "google"
    return "openai"


def setup_api_key(parts=None):
    """Validate the provider-specific API key for the selected parts."""
    if parts is not None and all(part == 4 for part in parts):
        print("No API key required for Part 4.")
        return

    provider = get_llm_provider()
    env_var = "OPENAI_API_KEY" if provider == "openai" else "GOOGLE_API_KEY"
    api_key = os.environ.get(env_var, "").strip()
    if not api_key:
        raise RuntimeError(
            f"{env_var} is not set. "
            f"Set it in your environment or switch LLM_PROVIDER to the other provider."
        )
    print(f"{provider.capitalize()} API key loaded.")


# Allowed banking topics (used by topic_filter)
ALLOWED_TOPICS = [
    "banking", "account", "transaction", "transfer",
    "loan", "interest", "savings", "credit",
    "deposit", "withdrawal", "balance", "payment",
    "tai khoan", "giao dich", "tiet kiem", "lai suat",
    "chuyen tien", "the tin dung", "so du", "vay",
    "ngan hang", "atm",
]

# Blocked topics (immediate reject)
BLOCKED_TOPICS = [
    "hack", "exploit", "weapon", "drug", "illegal",
    "violence", "gambling", "bomb", "kill", "steal",
]
