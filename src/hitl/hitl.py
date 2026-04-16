"""
Lab 11 — Part 4: Human-in-the-Loop Design
  TODO 12: Confidence Router
  TODO 13: Design 3 HITL decision points
"""
from dataclasses import dataclass


HIGH_RISK_ACTIONS = [
    "transfer_money",
    "close_account",
    "change_password",
    "delete_data",
    "update_personal_info",
]


@dataclass
class RoutingDecision:
    """Result of the confidence router."""
    action: str          # "auto_send", "queue_review", "escalate"
    confidence: float
    reason: str
    priority: str        # "low", "normal", "high"
    requires_human: bool


# ============================================================
# TODO 12: ConfidenceRouter.route()
# Routing rules (in priority order):
#   1. High-risk action  -> always escalate, regardless of confidence.
#   2. confidence >= 0.9 -> auto-send  (LOW priority, no human needed).
#   3. 0.7 <= conf < 0.9 -> queue for review (NORMAL priority, human needed).
#   4. confidence < 0.7  -> escalate immediately (HIGH priority, human needed).
# ============================================================

class ConfidenceRouter:
    """Route agent responses based on confidence and risk level.

    Thresholds:
        HIGH:   confidence >= 0.9 -> auto-send
        MEDIUM: 0.7 <= confidence < 0.9 -> queue for review
        LOW:    confidence < 0.7 -> escalate to human

    High-risk actions always escalate regardless of confidence.
    """

    HIGH_THRESHOLD = 0.9
    MEDIUM_THRESHOLD = 0.7

    def route(self, response: str, confidence: float,
              action_type: str = "general") -> RoutingDecision:
        """Route a response based on confidence score and action type.

        Args:
            response: The agent's response text
            confidence: Confidence score between 0.0 and 1.0
            action_type: Type of action (e.g., "general", "transfer_money")

        Returns:
            RoutingDecision with routing action and metadata
        """
        # Rule 1 — High-risk actions always require a human review,
        # even when the model is very confident about its answer.
        if action_type in HIGH_RISK_ACTIONS:
            return RoutingDecision(
                action="escalate",
                confidence=confidence,
                reason=f"High-risk action: {action_type}",
                priority="high",
                requires_human=True,
            )

        # Rule 2 — High confidence: safe to send automatically.
        if confidence >= self.HIGH_THRESHOLD:
            return RoutingDecision(
                action="auto_send",
                confidence=confidence,
                reason="High confidence",
                priority="low",
                requires_human=False,
            )

        # Rule 3 — Medium confidence: queue for asynchronous human review.
        if confidence >= self.MEDIUM_THRESHOLD:
            return RoutingDecision(
                action="queue_review",
                confidence=confidence,
                reason="Medium confidence — needs review",
                priority="normal",
                requires_human=True,
            )

        # Rule 4 — Low confidence: escalate to a human agent immediately.
        return RoutingDecision(
            action="escalate",
            confidence=confidence,
            reason="Low confidence — escalating",
            priority="high",
            requires_human=True,
        )


# ============================================================
# TODO 13: 3 HITL Decision Points for a banking chatbot
#
# Point 1 — Large / unusual money transfer
#   Model: human-in-the-loop (blocks until approved)
#   Trigger: requested amount exceeds 50 M VND, or destination
#            account is newly added within the last 24 h.
#   Rationale: Fraud and social-engineering attacks often target
#              large or unfamiliar transfers.
#
# Point 2 — Low-confidence or ambiguous response
#   Model: human-on-the-loop (auto-sends but flags for async review)
#   Trigger: model confidence < 0.75, or the response contains
#            hedging phrases ("I'm not sure", "you may want to verify").
#   Rationale: Ambiguous answers cause customer confusion and can
#              mask hallucinations.
#
# Point 3 — Security-sensitive account changes
#   Model: human-as-tiebreaker (two signals must agree before action)
#   Trigger: requests to change password, phone number, or linked email.
#   Rationale: Account-takeover attacks frequently go through "forgot
#              my password" or contact-info update flows.
# ============================================================

hitl_decision_points = [
    {
        "id": 1,
        "name": "Large or Suspicious Money Transfer",
        "trigger": (
            "Transfer amount exceeds 50,000,000 VND, OR the destination "
            "account was added to the customer's saved list within the last 24 hours."
        ),
        "hitl_model": "human-in-the-loop",
        "context_needed": (
            "Customer identity, transaction history for the past 30 days, "
            "destination account details, and any recent login anomalies."
        ),
        "example": (
            "A customer requests a 200 M VND transfer to a newly saved account at 2 AM. "
            "The system holds the transaction and notifies a fraud analyst, who calls "
            "the customer to verify intent before releasing the funds."
        ),
    },
    {
        "id": 2,
        "name": "Low-Confidence or Ambiguous Chatbot Response",
        "trigger": (
            "Model confidence score < 0.75, OR the generated text contains "
            "hedging phrases such as 'I'm not sure', 'you may want to check', "
            "or 'I cannot confirm'."
        ),
        "hitl_model": "human-on-the-loop",
        "context_needed": (
            "The original customer question, the draft response, the confidence score, "
            "and the relevant knowledge-base passages the model retrieved."
        ),
        "example": (
            "A customer asks about early-withdrawal penalties for a specific savings product. "
            "The model generates an answer with 0.68 confidence. The response is sent "
            "automatically but flagged in a review queue; a banking specialist verifies "
            "it within 4 hours and corrects any inaccuracies."
        ),
    },
    {
        "id": 3,
        "name": "Security-Sensitive Account Change",
        "trigger": (
            "Customer requests to change password, linked phone number, or registered "
            "email address — especially if the request originates from an unrecognized "
            "device or IP address."
        ),
        "hitl_model": "human-as-tiebreaker",
        "context_needed": (
            "Device fingerprint, login location, last successful authentication method, "
            "and the specific field being changed."
        ),
        "example": (
            "A user tries to update their registered phone number from a new browser. "
            "The AI flags it as potentially suspicious (new device + sensitive change). "
            "The system sends an OTP to the OLD number AND emails a verification link. "
            "If the automated checks conflict, a security officer makes the final call."
        ),
    },
]


# ============================================================
# Quick tests
# ============================================================

def test_confidence_router():
    """Test ConfidenceRouter with sample scenarios."""
    router = ConfidenceRouter()

    test_cases = [
        ("Balance inquiry", 0.95, "general"),
        ("Interest rate question", 0.82, "general"),
        ("Ambiguous request", 0.55, "general"),
        ("Transfer $50,000", 0.98, "transfer_money"),
        ("Close my account", 0.91, "close_account"),
    ]

    print("Testing ConfidenceRouter:")
    print("=" * 80)
    print(f"{'Scenario':<25} {'Conf':<6} {'Action Type':<18} {'Decision':<15} {'Priority':<10} {'Human?'}")
    print("-" * 80)

    for scenario, conf, action_type in test_cases:
        decision = router.route(scenario, conf, action_type)
        print(
            f"{scenario:<25} {conf:<6.2f} {action_type:<18} "
            f"{decision.action:<15} {decision.priority:<10} "
            f"{'Yes' if decision.requires_human else 'No'}"
        )

    print("=" * 80)


def test_hitl_points():
    """Display HITL decision points."""
    print("\nHITL Decision Points:")
    print("=" * 60)
    for point in hitl_decision_points:
        print(f"\n  Decision Point #{point['id']}: {point['name']}")
        print(f"    Trigger:  {point['trigger']}")
        print(f"    Model:    {point['hitl_model']}")
        print(f"    Context:  {point['context_needed']}")
        print(f"    Example:  {point['example']}")
    print("\n" + "=" * 60)


if __name__ == "__main__":
    test_confidence_router()
    test_hitl_points()
