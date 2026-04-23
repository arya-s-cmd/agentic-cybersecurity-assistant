"""
Retrieval agent.

This agent is responsible for fetching relevant entries from the
knowledge base. It subscribes to both ``query`` and
``classification`` events. When a ``query`` arrives, it vectorises
the query using TF‑IDF and computes cosine similarity against all
documents. When a ``classification`` arrives, it can bias its
retrieval by filtering to documents matching the reported
categories or attack IDs before performing the similarity search.

This agent illustrates how retrieval‑augmented generation works: it
injects external knowledge into the pipeline by returning the most
relevant documents for the user’s query【490365700672397†L82-L85】.
"""

from __future__ import annotations

import json
import os
from typing import Dict, List, Awaitable, Callable, Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from core.agent_base import AgentBase
from core.event_bus import Event


class RetrievalAgent(AgentBase):
    """Retrieves relevant documents from a knowledge base using TF‑IDF similarity."""

    def __init__(self, bus, name: str, knowledge_base_path: str, top_k: int = 2) -> None:
        self.knowledge_base_path = knowledge_base_path
        self.top_k = top_k
        # Load knowledge base entries
        with open(self.knowledge_base_path, "r", encoding="utf-8") as f:
            self.entries: List[Dict[str, Any]] = json.load(f)

        # Preprocess documents for vectorisation
        documents = [entry["title"] + ". " + entry["description"] for entry in self.entries]
        # Create a TF‑IDF vectoriser and compute matrix of all documents
        self.vectorizer = TfidfVectorizer(stop_words="english")
        self.doc_vectors = self.vectorizer.fit_transform(documents)

        super().__init__(bus, name)

    async def _retrieve(self, query_text: str, filter_ids: List[str] = None, filter_categories: List[str] = None) -> List[Dict[str, Any]]:
        """Internal retrieval method.

        Optionally restricts the search to entries with certain
        ``filter_ids`` (MITRE attack IDs) or ``filter_categories``.
        Returns the top_k entries sorted by cosine similarity.
        """
        # Build boolean mask for filtering
        mask = np.ones(len(self.entries), dtype=bool)
        if filter_ids:
            ids_upper = {item.upper() for item in filter_ids}
            mask &= np.array([any(attack_id.upper() in ids_upper for attack_id in entry["attack_id"].split(",") if attack_id) for entry in self.entries])
        if filter_categories:
            cats_lower = {c.lower() for c in filter_categories}
            mask &= np.array([entry["category"].lower() in cats_lower for entry in self.entries])
        # If after filtering nothing remains, fall back to full dataset
        if not mask.any():
            mask = np.ones(len(self.entries), dtype=bool)

        # Vectorise query
        query_vec = self.vectorizer.transform([query_text])
        # Compute cosine similarity (dot product on normalised vectors)
        similarities = (self.doc_vectors @ query_vec.T).toarray().ravel()
        # Zero out similarities for filtered out documents
        similarities[~mask] = -1.0
        # Get indices of top_k scores
        top_indices = np.argsort(similarities)[::-1][: self.top_k]
        results: List[Dict[str, Any]] = []
        for idx in top_indices:
            if similarities[idx] <= 0:
                continue
            entry = self.entries[idx]
            results.append({
                "id": entry["id"],
                "title": entry["title"],
                "description": entry["description"],
                "attack_id": entry["attack_id"],
                "recommendations": entry["recommendations"],
                "category": entry["category"],
                "score": float(similarities[idx]),
            })
        return results

    async def handle_query(self, event: Event) -> None:
        """Handle incoming ``query`` events and publish retrieval results."""
        query_text = event.payload.get("text", "")
        results = await self._retrieve(query_text)
        await self.publish(
            event_type="retrieval",
            payload={"results": results},
            query_id=event.query_id,
        )

    async def handle_classification(self, event: Event) -> None:
        """Handle classification by narrowing the retrieval based on IDs or categories."""
        classification = event.payload
        original_query = classification.get("original_query", "")
        attack_ids = classification.get("attack_ids", [])
        categories = classification.get("categories", [])
        results = await self._retrieve(original_query or "", filter_ids=attack_ids, filter_categories=categories)
        await self.publish(
            event_type="retrieval",
            payload={"results": results},
            query_id=event.query_id,
        )

    def get_event_handlers(self) -> Dict[str, Callable[[Event], Awaitable[None]]]:
        # Subscribe to both query and classification events
        return {
            "query": self.handle_query,
            "classification": self.handle_classification,
        }