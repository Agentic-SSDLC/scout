"""Tool adapter interface and implementations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class ToolAdapter(ABC):
    """Interface for integrating external tools with Scout.

    Implement this interface to add a new tool. Each adapter defines
    the tool's capabilities, input/output schemas, and invocation method.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Tool name."""
        ...

    @property
    @abstractmethod
    def capabilities(self) -> list[str]:
        """List of capabilities this tool provides."""
        ...

    @abstractmethod
    async def invoke(self, action: str, params: dict[str, Any]) -> dict[str, Any]:
        """Invoke the tool with the given action and parameters."""
        ...

    @abstractmethod
    def validate_scope(self, action: str, params: dict[str, Any], scope: Any) -> bool:
        """Check if the planned action is within the engagement scope."""
        ...
