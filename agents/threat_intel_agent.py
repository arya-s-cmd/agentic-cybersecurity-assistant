"""
Threat intelligence enrichment agent.

This agent listens for ``classification`` and ``retrieval`` events and
fetches additional context for identified attack techniques or
categories. In a production deployment, this might query external
threat‑intelligence APIs (e.g., Mitre ATT&CK, VirusTotal, or threat
feeds). To simulate such behaviour without external dependencies, we
return static enrichment data for common ATT&CK IDs and
categories【490365700672397†L156-L160】.

The agent introduces artificial delay to mimic network latency and
demonstrates asynchronous behaviour. It publishes a ``threat_intel``
event containing the enrichment information.
"""

from __future__ import annotations

import asyncio
from typing import Dict, List, Awaitable, Callable, Any

from core.agent_base import AgentBase
from core.event_bus import Event


class ThreatIntelAgent(AgentBase):
    """Fetch additional context for attack IDs or categories."""

    # Static mapping of enrichment data for demonstration purposes
    ENRICHMENT_DATA = {
        "T1566": {
            "recent_campaigns": [
                "APT29 phishing targeting energy sector",
                "Business email compromise scams impersonating suppliers",
            ],
            "sample_iocs": [
                "malicious-link.com",
                "92.51.123.10",
                "MD5:d41d8cd98f00b204e9800998ecf8427e",
            ],
            "related_cves": ["CVE-2023-23397", "CVE-2022-41091"],
        },
        "T1486": {
            "recent_campaigns": [
                "LockBit 3.0 targeting healthcare",
                "BlackCat ransomware via compromised RDP",
            ],
            "sample_iocs": ["hxxp://encrypted-files.xyz", "176.45.77.2"],
            "related_cves": ["CVE-2019-2725", "CVE-2020-1472"],
        },
        "T1071": {
            "recent_campaigns": ["C2 over Discord infrastructure"],
            "sample_iocs": ["example-c2.com", "185.199.108.153"],
            "related_cves": [],
        },
        "T1041": {
            "recent_campaigns": ["Data theft via FTP in financial sector"],
            "sample_iocs": ["ftp.bad-domain.tld"],
            "related_cves": [],
        },
        "T1020": {
            "recent_campaigns": ["DNS tunnelling exfiltration in telecom"],
            "sample_iocs": ["dns-bot.net"],
            "related_cves": [],
        },
        "T1003": {
            "recent_campaigns": ["Credential dumping via ProcDump"],
            "sample_iocs": ["malicious-procdump.exe"],
            "related_cves": [],
        },
        "T1505": {
            "recent_campaigns": ["SQL injection in e‑commerce checkout"],
            "sample_iocs": ["UNION SELECT --"],
            "related_cves": ["CVE-2019-11043"],
        },
    }

    async def _fetch_enrichment(self, attack_ids: List[str], categories: List[str]) -> Dict[str, Any]:
        """Simulate an asynchronous fetch to enrich threat information."""
        await asyncio.sleep(0.1)  # Simulate network/API latency
        intel: Dict[str, Any] = {}
        # Provide intel per attack ID if available
        for attack_id in attack_ids:
            if attack_id.upper() in self.ENRICHMENT_DATA:
                intel[attack_id.upper()] = self.ENRICHMENT_DATA[attack_id.upper()]
        # Provide generic notes for categories if no attack IDs present
        if not intel:
            for category in categories:
                # Fallback: simple notes per category
                intel[category] = {
                    "recent_campaigns": [f"No recent campaigns recorded for category {category}"],
                    "sample_iocs": [],
                    "related_cves": [],
                }
        return intel

    async def handle_classification(self, event: Event) -> None:
        classification = event.payload
        attack_ids = classification.get("attack_ids", [])
        categories = classification.get("categories", [])
        # Fetch enrichment data
        intel = await self._fetch_enrichment(attack_ids, categories)
        await self.publish(
            event_type="threat_intel",
            payload={"intel": intel},
            query_id=event.query_id,
        )

    async def handle_retrieval(self, event: Event) -> None:
        # Derive attack IDs from retrieved documents
        results = event.payload.get("results", [])
        ids: List[str] = []
        categories: List[str] = []
        for entry in results:
            # Some entries may have multiple IDs separated by comma
            ids.extend([aid.strip() for aid in entry.get("attack_id", "").split(",") if aid])
            categories.append(entry.get("category", ""))
        ids = list(dict.fromkeys(ids))
        categories = list(dict.fromkeys([c for c in categories if c]))
        intel = await self._fetch_enrichment(ids, categories)
        await self.publish(
            event_type="threat_intel",
            payload={"intel": intel},
            query_id=event.query_id,
        )

    def get_event_handlers(self) -> Dict[str, Callable[[Event], Awaitable[None]]]:
        # Subscribes to both classification and retrieval events
        return {
            "classification": self.handle_classification,
            "retrieval": self.handle_retrieval,
        }