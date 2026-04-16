"""
Lab 11 — Helper Utilities
"""
async def chat_with_agent(agent, runner, user_message: str, session_id=None):
    """Send a message to the agent and get the response.

    Args:
        agent: The LlmAgent instance
        runner: The InMemoryRunner instance
        user_message: Plain text message to send
        session_id: Optional session ID to continue a conversation

    Returns:
        Tuple of (response_text, session)
    """
    if hasattr(agent, "respond"):
        return await agent.respond(user_message, session_id=session_id)

    raise TypeError(
        "Unsupported agent type for chat_with_agent(). "
        "Expected an object with an async respond() method."
    )
