from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from agentrecon.config import ScanConfig
from agentrecon.graph.models import Component


class BaseAdapter(ABC):
    def __init__(self, config: ScanConfig) -> None:
        self._config = config

    @abstractmethod
    async def discover(self) -> list[Component]:
        """Return the initial set of components visible from this source."""
        ...

    @abstractmethod
    async def enumerate(self, component: Component) -> dict[str, Any]:
        """Return additional detail about an already-discovered component."""
        ...
