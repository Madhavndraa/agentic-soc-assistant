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
    """Get top attacking IPs. Returns data + metadata for unavailable-data handling."""
    logger.info(f"Tool: get_top_attackers(limit={params.limit}, protocol={params.protocol})")
    
    results = await repositories.get_top_attackers(
        db, 
        limit=params.limit, 
        protocol=params.protocol,
        time_start=params.time_start,
        time_end=params.time_end
    )
    
    return results
