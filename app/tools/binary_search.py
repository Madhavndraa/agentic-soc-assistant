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
    """Search for binaries and malware."""
    logger.info(f"Tool: search_binaries(hash_value={params.hash_value}, filename={params.filename})")
    
    results = await repositories.search_binaries(
        db, 
        limit=params.limit,
        hash_value=params.hash_value,
        filename=params.filename,
        domain=params.domain,
        ip_address=params.ip_address
    )
    
    return results
