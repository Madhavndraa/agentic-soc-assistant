import logging
from typing import Any, Dict
import aiosqlite

from app.models.schemas import ToolParameters
from app.database import repositories
from app.tools.mitre_mapping import enrich_mitre_data

logger = logging.getLogger(__name__)

async def execute(
    db: aiosqlite.Connection,
    params: ToolParameters,
) -> Dict[str, Any]:
    """Get MITRE ATT&CK mapping summary."""
    logger.info(f"Tool: get_mitre_mapping(protocol={params.protocol}, ip_address={params.ip_address})")
    
    results = await repositories.get_mitre_summary(
        db, 
        limit=params.limit,
        protocol=params.protocol,
        ip_address=params.ip_address,
        time_start=params.time_start,
        time_end=params.time_end
    )
    
    # Enrich the data with human-readable names and tactics
    if results.get("data"):
        for row in results["data"]:
            if row.get("mitre_ttps"):
                # Handle cases where it might be a JSON string or comma-separated
                import json
                try:
                    ttps = json.loads(row["mitre_ttps"]) if isinstance(row["mitre_ttps"], str) and row["mitre_ttps"].startswith("[") else row["mitre_ttps"].split(",")
                    row["enriched_ttps"] = enrich_mitre_data(ttps)
                except Exception as e:
                    logger.warning(f"Failed to parse mitre_ttps: {row['mitre_ttps']} - {e}")
                    row["enriched_ttps"] = []
                    
    return results
