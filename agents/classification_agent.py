"""
Classification agent.

This agent listens for ``query`` events, examines the query text and
produces a classification describing the likely threat category and
related MITRE ATT&CK techniques. Classification helps subsequent
agents tailor their processing: for example, the retrieval agent can
prioritise documents from the same category and the threat‑intel
agent can fetch contextual data for relevant attack IDs.  

The classifier uses simple heuristics: it matches known MITRE IDs
present in the query and checks for keywords associated with threat
categories. Although rudimentary compared to a machine‑learning
classifier, this rule‑based approach demonstrates how structured
metadata can guide an agentic pipeline.
"""

from __future__ import annotations

import re
from typing import Dict, Awaitable, Callable

from core.agent_base import AgentBase
from core.event_bus import Event


class ClassificationAgent(AgentBase):
    """Rule‑based classification agent for cybersecurity queries."""

    MITRE_PATTERN = re.compile(r"T\d{4}", re.IGNORECASE)

    # Mapping of keywords to high level categories
    KEYWORD_CATEGORIES = {
        "phishing": "phishing",
        "ransomware": "ransomware",
        "ddos": "ddos",
        "sql injection": "sql_injection",
        "command and control": "c2",
        "c2": "c2",
        "credential dumping": "credential_dumping",
        "data exfiltration": "data_exfiltration",
        "exfiltration": "data_exfiltration",
    }

    async def handle_query(self, event: Event) -> None:
        """Process a ``query`` event and publish a ``classification`` event."""
        query_text: str = event.payload.get("text", "").lower()
        attack_ids = []
        categories = []

        # Extract any explicit MITRE identifiers (e.g. T1566)
        for match in self.MITRE_PATTERN.findall(query_text):
            attack_ids.append(match.upper())

        # Determine categories based on keyword presence
        for keyword, category in self.KEYWORD_CATEGORIES.items():
            if keyword in query_text:
                categories.append(category)

        # Deduplicate
        attack_ids = list(dict.fromkeys(attack_ids))
        categories = list(dict.fromkeys(categories))

        # If nothing matched, mark as unknown
        if not categories and not attack_ids:
            categories = ["unknown"]

        classification = {
            "categories": categories,
            "attack_ids": attack_ids,
            "original_query": query_text,
        }

        # Publish classification result
        await self.publish(
            event_type="classification",
            payload=classification,
            query_id=event.query_id,
        )

    def get_event_handlers(self) -> Dict[str, Callable[[Event], Awaitable[None]]]:
        return {"query": self.handle_query}