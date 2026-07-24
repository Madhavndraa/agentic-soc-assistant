import logging
from typing import Any, Dict
import aiosqlite

from app.models.schemas import ToolParameters
from app.database import repositories

logger = logging.getLogger(__name__)

async def execute(
    db: aiosqlite.Connection,
    params: ToolParameters,
) -> Dict[str, Any]:
    """Search for an IP address across all log collections."""
    logger.info(f"Tool: investigate_ip(ip_address={params.ip_address})")
    
    if not params.ip_address:
        return {
            "tool": "investigate_ip",
            "data": [],
            "metadata": {
                "tables_searched": [],
                "fields_requested": ["ip_address"],
                "fields_available": False,
                "error": "IP address is required for investigation."
            }
        }
        
    results = await repositories.investigate_ip(
        db, 
        ip_address=params.ip_address
    )
    
    return results
