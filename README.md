# Agentic Cybersecurity Assistant

This repository contains a Python implementation of an event‑driven multi‑agent cybersecurity assistant. It uses an asynchronous event bus to coordinate specialised agents that perform classification, knowledge retrieval, summarisation, threat intelligence enrichment and report assembly. The design is modular and extensible: each agent subscribes to specific event types and publishes new events, enabling concurrent processing and loose coupling.

## Architecture overview

The system is composed of an event bus and several asynchronous agents:

1. **Event Bus (`core/event_bus.py`)** – A central message broker that routes events between agents.  Agents subscribe to specific event types and publish new events to drive the workflow.  This decouples components and enables parallel processing.  Each event carries a `query_id` so multiple queries can be processed concurrently.
2. **Base Agent (`core/agent_base.py`)** – Defines common behaviour for all agents and registers subscriptions with the event bus.  Agents publish new events through the bus without knowing which other agents will consume them.
3. **Classification Agent** – Listens for `query` events, performs keyword‑based and MITRE ID classification, and publishes a `classification` event containing the detected categories and attack IDs.
4. **Retrieval Agent** – Listens for both `query` and `classification` events, retrieves relevant knowledge base entries using TF‑IDF similarity and optional filters, and publishes a `retrieval` event with results and scores.
5. **Analysis Agent** – Listens for `retrieval` events, applies a TextRank‑style extractive summarisation algorithm to each document and publishes an `analysis` event containing concise summaries.
6. **Threat Intelligence Agent** – Listens for `classification` and `retrieval` events, simulates enrichment with threat intelligence data (campaigns, indicators and CVEs) and publishes a `threat_intel` event.
7. **Report Assembler** – Listens for `classification`, `analysis` and `threat_intel` events.  Once analysis and threat intel have been received for a query, it assembles a detailed report and publishes a `report` event.  This demonstrates coordinated state management in multi‑agent workflows【269943528007054†L66-L70】.

Agents communicate via lightweight event objects.  Each event carries a `query_id` so multiple queries can be processed concurrently.  The orchestrated flow mirrors best practices in open‑source multi‑agent orchestration frameworks like OpenClaw, where parallel agents collaborate, increasing throughput and reducing latency【269943528007054†L52-L56】.

## Running the assistant

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Launch the assistant:

   ```bash
   python main.py
   ```

3. When prompted, enter a security indicator (e.g., `phishing`, `T1486`, `sql injection`).  The system will run the full event‑driven pipeline and output a comprehensive report.

## Extensibility

This architecture is designed for extension:

* Add new agents by subclassing `BaseAgent` and subscribing to specific event types.  Examples include a **Machine Learning Classifier Agent** that uses a trained model instead of rules, or a **Real Threat Intel Agent** that calls external APIs.
* Swap the retrieval method with a vector database or semantic search engine for more accurate matches【490365700672397†L82-L85】.
* Integrate with LangChain or OpenClaw runtime for agent orchestration at scale, adopting features like parallel agent scheduling, dynamic load balancing and observability【269943528007054†L115-L120】.
* Hook the report assembler to send findings to ticketing systems, dashboards or chat platforms.
