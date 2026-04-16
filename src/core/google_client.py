"""
Google GenAI client helpers for the lab.
"""
import os

from google import genai


def get_google_client():
    """Create a Google GenAI client from environment configuration."""
    return genai.Client(api_key=os.environ.get("GOOGLE_API_KEY"))


def get_default_google_model() -> str:
    """Return the default Google model for lab tasks."""
    return os.environ.get("GOOGLE_MODEL", "gemini-2.5-flash-lite")
