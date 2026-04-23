"""
Event bus infrastructure for coordinating asynchronous agents.

This module provides a simple event-driven framework inspired by
agent orchestration platforms like OpenClaw. It allows agents to
subscribe to specific event types and dispatch events asynchronously
to multiple listeners. Each event carries a ``query_id`` so that
agents handling different queries concurrently do not interfere with
each other. When an event is dispatched, the bus creates a task for
each subscribed handler; this design supports parallel processing of
events and scales across multiple agents.

Unlike a traditional synchronous pipeline, the event bus decouples
producers and consumers: agents publish events without waiting for
responses, and the bus delivers them as tasks scheduled on the
``asyncio`` event loop. This approach mirrors the event-driven
architecture described in OpenClaw, which achieves high throughput
by parallelising agent execution【269943528007054†L35-L38】【269943528007054†L115-L120】.

Usage example:

    bus = EventBus()
    classifier = ClassificationAgent(bus)
    retriever = RetrievalAgent(bus)
    # ... other agents
    await bus.dispatch(Event("query", {"text": "phishing email"}, query_id="Q1"))

When dispatching events, the bus schedules each subscribed handler as
a task. Agents can publish new events by invoking ``bus.dispatch``
inside their handlers. The bus does not enforce any ordering beyond
per-event concurrency; it is the responsibility of agents to handle
out-of-order messages if necessary.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List


@dataclass
class Event:
    """Representation of an event flowing through the bus."""

    event_type: str
    payload: Dict[str, Any]
    query_id: str


class EventBus:
    """Simple asynchronous event bus.

    Agents register callbacks for specific event types via
    ``subscribe``. When an event is dispatched, the bus schedules
    each callback concurrently and awaits their completion. The bus
    maintains no state about events beyond dispatch; all context must
    be carried in the event payload or query_id.  
    
    This design supports multiple queries being processed in parallel
    by multiple agents. Because callbacks are executed in separate
    tasks, slow handlers do not block others, enabling throughput
    improvements similar to those achieved by OpenClaw【269943528007054†L35-L38】.
    """

    def __init__(self) -> None:
        # Mapping from event type to list of callback coroutines
        self._subscribers: Dict[str, List[Callable[[Event], Awaitable[None]]]] = defaultdict(list)

    def subscribe(self, event_type: str, callback: Callable[[Event], Awaitable[None]]) -> None:
        """Register a callback to be invoked when events of ``event_type`` are dispatched."""
        self._subscribers[event_type].append(callback)

    async def dispatch(self, event: Event) -> None:
        """Dispatch an event to all subscribed handlers.

        For each subscriber to the event's type, a new task is created
        to invoke the handler asynchronously. The bus awaits all
        handlers before returning. If a handler raises an exception,
        it is logged but does not stop other handlers.
        """
        handlers = self._subscribers.get(event.event_type, [])
        if not handlers:
            return
        tasks = []
        for handler in handlers:
            # Schedule each handler as an independent task
            tasks.append(asyncio.create_task(self._invoke_handler(handler, event)))
        # Wait for all handler tasks to complete
        await asyncio.gather(*tasks)

    async def _invoke_handler(self, handler: Callable[[Event], Awaitable[None]], event: Event) -> None:
        """Invoke a handler for an event, catching exceptions."""
        try:
            await handler(event)
        except Exception as exc:
            # In a production system you'd use proper logging here.
            print(f"Error in handler for event {event.event_type} (query {event.query_id}): {exc}")