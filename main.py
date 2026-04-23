"""
Entry point for the Agentic Cybersecurity Assistant.

This script wires up the event bus and all agents, then exposes a
simple command‑line interface allowing users to enter security queries
interactively. For each query, the system performs classification,
retrieval, analysis, threat‑intel enrichment and report assembly in
parallel, mirroring the architecture of high‑throughput agentic
platforms like OpenClaw【269943528007054†L35-L38】【269943528007054†L66-L70】.  

Running this script launches an asyncio event loop. Users can enter
multiple queries sequentially, and each query is processed with its
own ``query_id`` so that results do not interfere. Type ``exit`` or
``quit`` to terminate the program.

Usage::

    python main.py
"""

from __future__ import annotations

import asyncio
import os
import sys

# The following imports use a dynamic path adjustment to allow the
# script to be executed directly with `python main.py` or as a module
# via ``python -m <package>.main``. It appends the current directory
# to ``sys.path`` so that relative imports resolve.
import os as _os
import sys as _sys

# Add the parent directory to sys.path so that relative imports resolve
_current_dir = _os.path.dirname(_os.path.abspath(__file__))
if _current_dir not in _sys.path:
    _sys.path.insert(0, _current_dir)

from core.event_bus import EventBus, Event
from agents import (
    ClassificationAgent,
    RetrievalAgent,
    AnalysisAgent,
    ThreatIntelAgent,
    ReportAssemblerAgent,
)


async def run_query(bus: EventBus, query_id: str, query_text: str) -> str:
    """Dispatch a query and wait for the final report.

    Subscribes to ``report`` events for this ``query_id``, sends a
    ``query`` event, then awaits the report. Returns the report
    text when available.
    """
    report_event = asyncio.Event()
    report_container: dict = {}

    async def report_handler(event: Event) -> None:
        if event.query_id == query_id:
            report_container["text"] = event.payload.get("report", "")
            report_event.set()

    # Register temporary listener for the report
    bus.subscribe("report", report_handler)
    # Dispatch the query event
    await bus.dispatch(Event(event_type="query", payload={"text": query_text}, query_id=query_id))
    # Wait for the report to be assembled
    await report_event.wait()
    # Return the report text
    return report_container.get("text", "")


async def interactive_loop() -> None:
    """Run an interactive loop allowing the user to submit queries."""
    bus = EventBus()
    # Determine path to knowledge base relative to this file
    base_dir = os.path.dirname(os.path.abspath(__file__))
    kb_path = os.path.join(base_dir, "data", "knowledge_base.json")
    # Instantiate agents
    ClassificationAgent(bus, name="Classifier")
    RetrievalAgent(bus, name="Retriever", knowledge_base_path=kb_path, top_k=2)
    AnalysisAgent(bus, name="Analyser", sentences_to_keep=2)
    ThreatIntelAgent(bus, name="ThreatIntel")
    ReportAssemblerAgent(bus, name="Reporter")
    # Query counter for generating unique IDs
    counter = 0
    print("Agentic Cybersecurity Assistant")
    print("Enter a security topic, attack technique (e.g. T1566), or a brief description.")
    print("Type 'exit' or 'quit' to terminate.\n")
    loop = asyncio.get_event_loop()
    # Use a separate executor for input to avoid blocking the event loop
    while True:
        try:
            # Use run_in_executor to read input without blocking event loop
            query_text = await loop.run_in_executor(None, sys.stdin.readline)
            if query_text is None:
                break
            query_text = query_text.strip()
            if query_text.lower() in {"exit", "quit"}:
                print("Exiting.")
                break
            if not query_text:
                continue
            counter += 1
            query_id = f"Q{counter:04d}"
            # Launch a task for this query
            report = await run_query(bus, query_id, query_text)
            print(report)
            print()
        except KeyboardInterrupt:
            print("\nInterrupted. Exiting.")
            break


def main() -> None:
    asyncio.run(interactive_loop())


if __name__ == "__main__":
    main()