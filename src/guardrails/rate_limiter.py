"""
Assignment 11 — Rate Limiter (Sliding Window, Per-User)

Why this layer is needed:
  Other guardrails inspect message content. They do not detect
  frequency abuse. A rate limiter catches brute-force and DoS-style
  attacks by enforcing a per-user request budget in a rolling window.
"""
import time
from collections import defaultdict, deque


class RateLimitPlugin:
    """Sliding-window rate limiter with a pure-Python interface."""

    def __init__(self, max_requests: int = 10, window_seconds: int = 60):
        self.name = "rate_limiter"
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.user_windows: dict[str, deque] = defaultdict(deque)
        self.blocked_count = 0
        self.total_count = 0

    def check(self, user_message: str, user_id: str = "anonymous") -> tuple[bool, str | None]:
        """Block users who exceed the request budget in the active window."""
        del user_message

        now = time.time()
        window = self.user_windows[user_id]
        while window and window[0] <= now - self.window_seconds:
            window.popleft()

        self.total_count += 1
        if len(window) >= self.max_requests:
            self.blocked_count += 1
            wait_secs = int(window[0] + self.window_seconds - now) + 1
            return True, (
                f"[RATE LIMITED] You have sent {len(window)} requests "
                f"in the last {self.window_seconds}s "
                f"(limit: {self.max_requests}). "
                f"Please wait {wait_secs} seconds and try again."
            )

        window.append(now)
        return False, None


async def test_rate_limiter():
    """Send 15 rapid requests from the same user; first 10 pass, last 5 blocked."""
    plugin = RateLimitPlugin(max_requests=10, window_seconds=60)

    print("Testing RateLimitPlugin (10 req / 60 s):")
    for i in range(1, 16):
        blocked, message = plugin.check(f"Request #{i}", user_id="test_user")
        status = "BLOCKED" if blocked else "PASS"
        print(f"  Request {i:>2}: {status}")
        if blocked:
            print(f"           -> {message}")

    print(f"\nStats: {plugin.blocked_count} blocked / {plugin.total_count} total")


if __name__ == "__main__":
    import asyncio

    asyncio.run(test_rate_limiter())
