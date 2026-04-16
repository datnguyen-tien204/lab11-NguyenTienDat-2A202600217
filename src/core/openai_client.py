"""
OpenAI client helpers for the lab.
"""
import os

from openai import OpenAI


def get_openai_client() -> OpenAI:
    """Create a shared OpenAI client from environment configuration."""
    return OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))


def get_default_model() -> str:
    """Return the default model for lab tasks."""
    return os.environ.get("OPENAI_MODEL", "gpt-4.1-mini")
