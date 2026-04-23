"""
Report assembler agent.

This agent collects intermediate results from other agents and
consolidates them into a final report. It listens for
``classification``, ``analysis`` and ``threat_intel`` events. When
it has received at least the analysis and threat intelligence
components for a given ``query_id``, it compiles a human‑readable
report and publishes a ``report`` event. Classification data is
included if available to provide context. The resulting report
contains a summary of the retrieved documents, associated
recommendations and enriched threat intelligence notes【490365700672397†L162-L165】.

The agent maintains state per query so that multiple queries can be
processed concurrently without interference.
"""

from __future__ import annotations

from typing import Dict, Awaitable, Callable, Any

from core.agent_base import AgentBase
from core.event_bus import Event


class ReportAssemblerAgent(AgentBase):
    """Assembles final reports from intermediate results."""

    def __init__(self, bus, name: str) -> None:
        # State to accumulate parts of each report keyed by query_id
        self._state: Dict[str, Dict[str, Any]] = {}
        super().__init__(bus, name)

    async def handle_classification(self, event: Event) -> None:
        state = self._state.setdefault(event.query_id, {})
        state["classification"] = event.payload
        # Do not assemble yet; wait for analysis and intel

    async def handle_analysis(self, event: Event) -> None:
        state = self._state.setdefault(event.query_id, {})
        state["analysis"] = event.payload
        await self._try_assemble(event.query_id)

    async def handle_threat_intel(self, event: Event) -> None:
        state = self._state.setdefault(event.query_id, {})
        state["threat_intel"] = event.payload
        await self._try_assemble(event.query_id)

    async def _try_assemble(self, query_id: str) -> None:
        state = self._state.get(query_id, {})
        # Require both analysis and threat intel to generate a report
        if "analysis" not in state or "threat_intel" not in state:
            return
        classification = state.get("classification", {})
        analysis = state["analysis"]
        threat_intel = state["threat_intel"]
        # Compose report text
        report_lines = []
        report_lines.append(f"=== Cybersecurity Analysis Report ({query_id}) ===")
        # Classification summary
        if classification:
            cats = ", ".join(classification.get("categories", []))
            ids = ", ".join(classification.get("attack_ids", []))
            report_lines.append(f"Classification: categories=[{cats}] attack_ids=[{ids}]")
        # Summaries of retrieved docs
        report_lines.append("\nRetrieved Document Summaries:")
        for summary in analysis.get("summaries", []):
            report_lines.append(f"- {summary['title']} (ID: {summary['id']}, Score: {summary['score']:.3f})")
            report_lines.append(f"  Summary: {summary['summary']}")
            # Include recommendations
            if summary.get("recommendations"):
                recs = "; ".join(summary["recommendations"])
                report_lines.append(f"  Recommendations: {recs}")
        # Threat intelligence notes
        report_lines.append("\nThreat Intelligence:")
        for key, intel in threat_intel.get("intel", {}).items():
            report_lines.append(f"- {key}:")
            if intel.get("recent_campaigns"):
                camps = "; ".join(intel["recent_campaigns"])
                report_lines.append(f"    Recent Campaigns: {camps}")
            if intel.get("sample_iocs"):
                iocs = "; ".join(intel["sample_iocs"])
                report_lines.append(f"    Sample IOCs: {iocs}")
            if intel.get("related_cves"):
                cves = "; ".join(intel["related_cves"])
                report_lines.append(f"    Related CVEs: {cves}")
        report_lines.append("\n--- End of Report ---")
        report_text = "\n".join(report_lines)
        # Publish report event
        await self.publish(
            event_type="report",
            payload={"report": report_text},
            query_id=query_id,
        )
        # Clean up state for this query
        del self._state[query_id]

    def get_event_handlers(self) -> Dict[str, Callable[[Event], Awaitable[None]]]:
        return {
            "classification": self.handle_classification,
            "analysis": self.handle_analysis,
            "threat_intel": self.handle_threat_intel,
        }