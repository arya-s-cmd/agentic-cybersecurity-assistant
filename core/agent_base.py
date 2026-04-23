"""
Base class and utilities for building asynchronous agents.

Agents are autonomous components that subscribe to event types on
``EventBus`` and publish new events in response. Each agent should
inherit from ``AgentBase`` and implement ``get_event_handlers`` to
define which event types it listens for. Handlers must be ``async``
functions accepting a single ``Event`` argument.

The base class automatically registers the agent's handlers with the
bus upon instantiation. Agents also have access to the bus via
``self.bus`` and can publish new events with ``self.publish``.

This design encourages loose coupling: agents need only know the
event types they handle and produce, not the identity of other
agents. Such decoupling mirrors the principles of distributed
multi‑agent orchestration frameworks like OpenClaw【269943528007054†L52-L56】.
"""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from typing import Dict, Callable, Awaitable, Any

from .event_bus import Event, EventBus


class AgentBase(ABC):
    """Abstract base class for all agents.

    Subclasses must override ``get_event_handlers`` to return a
    mapping from event type strings to async handler methods.  
    Handlers receive the ``Event`` and can publish new events via
    ``self.publish``.
    """

    def __init__(self, bus: EventBus, name: str) -> None:
        self.bus = bus
        self.name = name
        # Register handlers with the event bus
        for event_type, handler in self.get_event_handlers().items():
            self.bus.subscribe(event_type, handler)

    @abstractmethod
    def get_event_handlers(self) -> Dict[str, Callable[[Event], Awaitable[None]]]:
        """Return a mapping from event types to handler methods.

        Each handler must be an async function accepting an ``Event``.
        """

    async def publish(self, event_type: str, payload: Dict[str, Any], query_id: str) -> None:
        """Publish a new event to the bus.

        Agents should use this method to send new events; it wraps
        ``bus.dispatch`` for convenience.
        """
        await self.bus.dispatch(Event(event_type=event_type, payload=payload, query_id=query_id))