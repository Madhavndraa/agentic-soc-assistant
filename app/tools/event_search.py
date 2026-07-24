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
    """Search for events with filters."""
    logger.info(f"Tool: search_events(limit={params.limit})")
    
    results = await repositories.search_events(
        db, 
        limit=params.limit,
        ip_address=params.ip_address,
        username=params.username,
        protocol=params.protocol,
        dataset=params.dataset,
        time_start=params.time_start,
        time_end=params.time_end
    )
    
    return results
