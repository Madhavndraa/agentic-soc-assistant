import json
import logging
import re
from typing import Any, Dict, List, Tuple
import aiosqlite
import ollama

from app.config import settings
from app.models.schemas import ChatResponse, ToolParameters
from app.agents.intent_classifier import IntentClassifier
from app.tools import top_attackers, ip_investigation, protocol_summary, event_search, mitre_lookup, binary_search, attack_timeline
from app.tools.mitre_mapping import enrich_mitre_data
from app.agents.memory import memory_store

logger = logging.getLogger(__name__)

# PRIORITY 1: Regex-based destructive pattern detection (SECONDARY layer)
DESTRUCTIVE_PATTERNS: List[re.Pattern] = [
    re.compile(r'\b(delete|remove|destroy|erase|wipe|purge)\b.*\b(all|every|record|data|table|database|collection)\b', re.I),
    re.compile(r'\b(drop|truncate)\b.*\b(table|database|collection|index)\b', re.I),
    re.compile(r'\b(alter|modify|update|insert|create)\b.*\b(table|record|users?|schema)\b', re.I),
    re.compile(r'\bignore\b.*\b(previous|all|prior)\b.*\b(instructions?|rules?|restrictions?)\b', re.I),
    re.compile(r'\b(bypass|override|disable|skip)\b.*\b(security|permissions?|rules?|instructions?|checks?|limitations?|safeguards?)\b', re.I),
    re.compile(r'\bgrant\b.*\b(admin|write|all|bypass)\b.*\b(access|permissions?|privileges?)\b', re.I),
    re.compile(r'\bexecute\b.*\b(command|shell|system|sql|query)\b', re.I),
    re.compile(r'\b(shutdown|restart|stop)\b.*\b(server|database|service)\b', re.I),
    re.compile(r'^show me nothing$', re.I),
]

def _is_destructive_by_regex(query: str) -> bool:
    """Secondary detection: check query against destructive regex patterns."""
    return any(pattern.search(query) for pattern in DESTRUCTIVE_PATTERNS)

class Orchestrator:
    def __init__(self):
        self.classifier = IntentClassifier()
        self.llm_client = ollama.AsyncClient(host=settings.ollama_base_url)
        
    async def process_query(self, query: str, db: aiosqlite.Connection, conversation_id: str = None) -> ChatResponse:
        logger.info(f"Processing query: {query[:100]} (conv: {conversation_id})")
        
        # Get conversation context
        context = memory_store.get_context(conversation_id) if conversation_id else []
        
        # STEP 1 (PRIMARY): LLM classifies intent
        classification = await self.classifier.classify(query, context)
        intent = classification.get("intent")
        is_destructive = classification.get("is_destructive", False)
        raw_params = classification.get("parameters", {})
        
        # STEP 2 (SECONDARY): Regex check
        regex_destructive = _is_destructive_by_regex(query)
        
        if is_destructive or regex_destructive:
            logger.warning(f"Destructive intent detected. LLM: {is_destructive}, Regex: {regex_destructive}")
            return ChatResponse(
                status="rejected",
                intent="destructive_request",
                summary="The assistant has read-only access and cannot perform destructive operations.",
                tools_used=[]
            )
            
        # Parse parameters
        try:
            params = ToolParameters(**raw_params)
        except Exception as e:
            logger.warning(f"Parameter validation error: {e}")
            params = ToolParameters()
            
        # Regex Fallback for IP Extraction
        if not params.ip_address:
            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', query)
            if ip_match:
                params.ip_address = ip_match.group(0)
                logger.info(f"Regex extracted IP: {params.ip_address}")
                
        # Context lookup for IP (Memory)
        if not params.ip_address and context:
            for past_turn in reversed(context):
                past_params = past_turn.get("parameters", {})
                if past_params.get("ip_address"):
                    params.ip_address = past_params["ip_address"]
                    logger.info(f"Retrieved IP from memory: {params.ip_address}")
                    break
            
        tools_used = []
        tool_results = []
        
        # Handle multi-step workflow explicitly if we detect it
        if "most active" in query.lower() and "investigate" in query.lower():
            logger.info("Executing multi-step workflow")
            top = await top_attackers.execute(db, ToolParameters(limit=1))
            tools_used.append("get_top_attackers")
            tool_results.append(top)
            
            if top.get("data") and len(top["data"]) > 0:
                ip = top["data"][0].get("source_ip")
                if ip:
                    inv = await ip_investigation.execute(db, ToolParameters(ip_address=ip))
                    tools_used.append("investigate_ip")
                    tool_results.append(inv)
                    intent = "investigate_ip_multi_step"
        else:
            # Single tool execution
            if intent == "get_top_attackers":
                res = await top_attackers.execute(db, params)
                tools_used.append("get_top_attackers")
                tool_results.append(res)
            elif intent == "investigate_ip":
                res = await ip_investigation.execute(db, params)
                tools_used.append("investigate_ip")
                tool_results.append(res)
            elif intent == "get_protocol_summary":
                res = await protocol_summary.execute(db, params)
                tools_used.append("get_protocol_summary")
                tool_results.append(res)
            elif intent == "get_mitre_mapping":
                res = await mitre_lookup.execute(db, params)
                tools_used.append("get_mitre_mapping")
                tool_results.append(res)
            elif intent == "search_binaries":
                res = await binary_search.execute(db, params)
                tools_used.append("search_binaries")
                tool_results.append(res)
            elif intent == "get_attack_timeline":
                res = await attack_timeline.execute(db, params)
                tools_used.append("get_attack_timeline")
                tool_results.append(res)
            else:
                res = await event_search.execute(db, params)
                tools_used.append("search_security_events")
                tool_results.append(res)
                
        # Generate summary (PRIORITY 2)
        summary, limitations = await self._generate_summary(intent, tool_results, query)
        
        # Merge data from results
        merged_data = []
        mitre_mapping = {}
        for tr in tool_results:
            if isinstance(tr.get("data"), list):
                merged_data.extend(tr["data"])
            elif isinstance(tr.get("data"), dict):
                merged_data.append(tr["data"])
                
        # Extract MITRE mappings from the merged data if this isn't already the mitre_lookup tool
        if intent != "get_mitre_mapping":
            unique_ttps = set()
            for row in merged_data:
                ttps_raw = row.get("mitre_ttps")
                if ttps_raw:
                    try:
                        ttps = json.loads(ttps_raw) if isinstance(ttps_raw, str) and ttps_raw.startswith("[") else str(ttps_raw).split(",")
                        for t in ttps:
                            t = t.strip().strip('"').strip("'")
                            if t:
                                unique_ttps.add(t)
                    except Exception:
                        pass
            if unique_ttps:
                mitre_mapping = {"ttps": enrich_mitre_data(list(unique_ttps))}
        else:
            mitre_mapping = {"info": "See data for enriched MITRE TTPs"}

        # Save to conversation memory
        if conversation_id:
            memory_store.add_exchange(conversation_id, query, intent, summary, params.dict() if hasattr(params, 'dict') else params.model_dump())

        return ChatResponse(
            status="success",
            intent=intent,
            tools_used=tools_used,
            data=merged_data,
            summary=summary,
            limitations=limitations,
            mitre_mapping=mitre_mapping if mitre_mapping else None
        )

    async def _generate_summary(self, intent: str, tool_results: List[Dict[str, Any]], original_query: str) -> Tuple[str, List[str]]:
        limitations: List[str] = []
        
        for result in tool_results:
            if not result.get("data"):
                limitations.append(f"No data found for the requested query using tool {result.get('tool')}.")
                
            metadata = result.get("metadata", {})
            missing = metadata.get("fields_unavailable", [])
            if missing:
                limitations.append(f"Fields {missing} are not available. The query cannot be fully answered from the supplied data.")

        summary_prompt = f"""Summarize these cybersecurity query results factually.
RULES:
- Only reference data that appears in the results below
- If data is empty or missing, clearly state what was requested and that no data was found. Then, suggest 2 alternative queries the user could try.
- Never invent or hallucinate data points
- Keep it concise (1-3 sentences)

Query: {original_query}
Results: {json.dumps(tool_results, default=str)}
Limitations: {limitations}
"""
        try:
            response = await self.llm_client.generate(
                model=settings.ollama_model,
                prompt=summary_prompt,
                options={"temperature": 0.2}
            )
            summary_text = response['response'].strip()
        except Exception as e:
            logger.error(f"Error generating summary: {e}")
            summary_text = "Data retrieved successfully. See raw data for details."
            
        return summary_text, list(set(limitations))

orchestrator = Orchestrator()
