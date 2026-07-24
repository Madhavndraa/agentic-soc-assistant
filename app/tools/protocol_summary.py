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
    """Get protocol summary."""
    logger.info("Tool: get_protocol_summary()")
    
    results = await repositories.get_protocol_summary(db)
    
    return results
