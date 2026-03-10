from __future__ import annotations

import json
import re
from typing import Any

import anthropic
import structlog

from app.models import (
    DataFlowDiagram,
    DataFlowEdge,
    DataFlowNode,
    Threat,
    ThreatModelReport,
    ThreatModelSummary,
    TrustBoundary,
)
from app.prompts.threat_model_prompt import build_system_prompt

logger = structlog.get_logger(__name__)

CLAUDE_MODEL = "claude-sonnet-4-20250514"
MAX_TOKENS = 16384
CLAUDE_TIMEOUT = 180


def _extract_json(text: str) -> dict:
    """Extract a JSON object from Claude's response."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1:
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            pass

    raise ValueError("Could not extract valid JSON from Claude response")


def _build_user_content(
    file_trees: list[str],
    source_codes: list[str],
    app_description: str,
    repo_labels: list[str],
) -> str:
    """Build the user message for Claude with full source code."""
    parts: list[str] = []

    if app_description:
        parts.append(f"## Application Description\n{app_description}\n")

    for i, (tree, code, label) in enumerate(
        zip(file_trees, source_codes, repo_labels)
    ):
        parts.append(f"\n## Repository {i+1}: {label}\n")
        parts.append(f"### File Tree\n```\n{tree}\n```\n")
        if code:
            parts.append(f"### Source Code\n{code}\n")

    return "\n".join(parts)


def _parse_threats(raw: list[dict]) -> list[Threat]:
    results = []
    for item in raw:
        try:
            results.append(
                Threat(
                    id=str(item.get("id", "")),
                    title=str(item.get("title", "")),
                    category=str(item.get("category", "")),
                    severity=str(item.get("severity", "MEDIUM")),
                    affected_component=str(item.get("affected_component", "")),
                    entry_point=str(item.get("entry_point", "")),
                    data_flow=str(item.get("data_flow", "")),
                    attack_scenario=str(item.get("attack_scenario", "")),
                    prerequisites=list(item.get("prerequisites", [])),
                    impact=str(item.get("impact", "")),
                    likelihood=str(item.get("likelihood", "MEDIUM")),
                    existing_controls=list(item.get("existing_controls", [])),
                    recommended_mitigations=list(item.get("recommended_mitigations", [])),
                    evidence=list(item.get("evidence", [])),
                    effort_to_fix=str(item.get("effort_to_fix", "1d")),
                )
            )
        except Exception as e:
            logger.warning("threat_parse_error", error=str(e), item=item)
    return results


def _parse_data_flow(raw: dict) -> DataFlowDiagram:
    nodes = []
    for n in raw.get("nodes", []):
        nodes.append(DataFlowNode(
            id=str(n.get("id", "")),
            label=str(n.get("label", "")),
            type=str(n.get("type", "process")),
        ))
    edges = []
    for e in raw.get("edges", []):
        edges.append(DataFlowEdge(
            source=str(e.get("source", "")),
            target=str(e.get("target", "")),
            label=str(e.get("label", "")),
            threats=list(e.get("threats", [])),
        ))
    boundaries = []
    for b in raw.get("boundaries", []):
        boundaries.append(TrustBoundary(
            id=str(b.get("id", "")),
            label=str(b.get("label", "")),
            contains=list(b.get("contains", [])),
        ))
    mermaid = str(raw.get("mermaid_code", ""))
    return DataFlowDiagram(nodes=nodes, edges=edges, boundaries=boundaries, mermaid_code=mermaid)


def _parse_response(data: dict) -> ThreatModelReport:
    summary_raw = data.get("summary", {})
    stride = summary_raw.get("stride_breakdown", {})
    summary = ThreatModelSummary(
        total_threats=int(summary_raw.get("total_threats", 0)),
        critical=int(summary_raw.get("critical", 0)),
        high=int(summary_raw.get("high", 0)),
        medium=int(summary_raw.get("medium", 0)),
        low=int(summary_raw.get("low", 0)),
        repos_analyzed=int(summary_raw.get("repos_analyzed", 0)),
        files_scanned=int(summary_raw.get("files_scanned", 0)),
        stride_breakdown={str(k): int(v) for k, v in stride.items()},
    )

    return ThreatModelReport(
        summary=summary,
        threats=_parse_threats(data.get("threats", [])),
        data_flow=_parse_data_flow(data.get("data_flow", {})),
        architecture_overview=str(data.get("architecture_overview", "")),
    )


def generate_threat_model(
    file_trees: list[str],
    source_codes: list[str],
    app_description: str,
    repo_labels: list[str],
    api_key: str,
    language: str = "ru",
) -> ThreatModelReport:
    """Generate a threat model using Claude API by reading the source code."""
    client = anthropic.Anthropic(api_key=api_key, timeout=CLAUDE_TIMEOUT)

    system_prompt = build_system_prompt(language)
    user_content = _build_user_content(
        file_trees, source_codes, app_description, repo_labels
    )

    logger.info("claude_threat_model_request", model=CLAUDE_MODEL, content_size=len(user_content))

    response = client.messages.create(
        model=CLAUDE_MODEL,
        max_tokens=MAX_TOKENS,
        system=system_prompt,
        messages=[{"role": "user", "content": user_content}],
        timeout=CLAUDE_TIMEOUT,
    )

    text = response.content[0].text
    logger.info("claude_response_received", chars=len(text))
    raw = _extract_json(text)
    report = _parse_response(raw)

    logger.info(
        "threat_model_complete",
        total=report.summary.total_threats,
        critical=report.summary.critical,
        high=report.summary.high,
    )
    return report
