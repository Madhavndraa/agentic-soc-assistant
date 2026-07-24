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
    """Get attack timeline across all tables for an IP."""
    logger.info(f"Tool: get_attack_timeline(ip_address={params.ip_address})")
    
    results = await repositories.get_attack_timeline(
        db, 
        limit=params.limit,
        ip_address=params.ip_address,
        protocol=params.protocol
    )
    
    return results
