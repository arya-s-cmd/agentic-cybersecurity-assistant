"""
Analysis/summarisation agent.

This agent consumes ``retrieval`` events and produces summaries of
each retrieved document. It implements a basic extractive
summarisation algorithm inspired by TextRank: it splits the document
into sentences, computes TF‑IDF vectors for each sentence, builds a
similarity graph, runs PageRank and selects the highest‑ranking
sentences【490365700672397†L82-L85】. Although simplistic compared to
neural summarisation, it demonstrates analytical processing and
captures the essential information for downstream consumption.

This agent illustrates how multiple agents can operate in parallel on
different parts of the pipeline without blocking each other【269943528007054†L35-L38】.
"""

from __future__ import annotations

import re
from typing import Dict, List, Awaitable, Callable

import numpy as np
import networkx as nx
from sklearn.feature_extraction.text import TfidfVectorizer

from core.agent_base import AgentBase
from core.event_bus import Event


class AnalysisAgent(AgentBase):
    """Performs extractive summarisation of retrieved documents."""

    def __init__(self, bus, name: str, sentences_to_keep: int = 2) -> None:
        self.sentences_to_keep = sentences_to_keep
        super().__init__(bus, name)

    @staticmethod
    def _split_sentences(text: str) -> List[str]:
        """Naively split text into sentences using punctuation delimiters."""
        # Replace newline with space and split on period/question/exclamation
        raw_sentences = re.split(r"(?<=[.!?])\s+", text.replace("\n", " "))
        # Filter empty sentences and strip whitespace
        sentences = [s.strip() for s in raw_sentences if s.strip()]
        return sentences

    @staticmethod
    def _summarise_text(text: str, sentences_to_keep: int) -> str:
        sentences = AnalysisAgent._split_sentences(text)
        if len(sentences) <= sentences_to_keep:
            return " ".join(sentences)

        # Compute TF‑IDF vectors for sentences
        vectorizer = TfidfVectorizer(stop_words="english")
        tfidf_matrix = vectorizer.fit_transform(sentences)

        # Compute similarity matrix (cosine similarity)
        similarity_matrix = (tfidf_matrix * tfidf_matrix.T).toarray()
        # Zero diagonal to avoid self‑loops dominating the graph
        np.fill_diagonal(similarity_matrix, 0)

        # Build graph and run PageRank
        graph = nx.from_numpy_array(similarity_matrix)
        scores = nx.pagerank(graph)

        # Rank sentences by score
        ranked_indices = sorted(scores, key=scores.get, reverse=True)[:sentences_to_keep]
        ranked_indices.sort()  # Preserve original order in summary
        summary = " ".join([sentences[i] for i in ranked_indices])
        return summary

    async def handle_retrieval(self, event: Event) -> None:
        """Handle retrieval results by summarising each document."""
        results = event.payload.get("results", [])
        summaries = []
        for entry in results:
            summary_text = self._summarise_text(entry["description"], self.sentences_to_keep)
            summaries.append({
                "id": entry["id"],
                "title": entry["title"],
                "summary": summary_text,
                "attack_id": entry["attack_id"],
                "recommendations": entry["recommendations"],
                "category": entry["category"],
                "score": entry.get("score", 0.0),
            })
        await self.publish(
            event_type="analysis",
            payload={"summaries": summaries},
            query_id=event.query_id,
        )

    def get_event_handlers(self) -> Dict[str, Callable[[Event], Awaitable[None]]]:
        return {"retrieval": self.handle_retrieval}