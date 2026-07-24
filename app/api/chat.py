import logging
from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, Request, status
import aiosqlite
import asyncio
from pydantic import ValidationError

from app.models.schemas import ChatRequest, ChatResponse
from app.security.authentication import get_current_user
from app.database.client import get_readonly_db, get_db
from app.agents.orchestrator import orchestrator
from app.limiter import limiter

logger = logging.getLogger(__name__)
router = APIRouter()

async def audit_log(db: aiosqlite.Connection, username: str, query: str, response_status: str):
    """Log the query to the audit table."""
    try:
        await db.execute(
            "INSERT INTO audit_log (username, query, status) VALUES (?, ?, ?)",
            (username, query, response_status)
        )
        await db.commit()
    except Exception as e:
        logger.error(f"Failed to write to audit log: {e}")

@router.post("/api/v1/chat", response_model=ChatResponse)
@limiter.limit("20/minute")
async def chat(
    request: Request,
    chat_request: ChatRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db_readonly: aiosqlite.Connection = Depends(get_readonly_db),
    db_write: aiosqlite.Connection = Depends(get_db)
):
    username = current_user.get("username", "unknown")
    logger.info(f"Chat query from user '{username}': {chat_request.query[:100]}")
    
    try:
        # 60 second timeout for the LLM + DB operations
        response = await asyncio.wait_for(
            orchestrator.process_query(chat_request.query, db_readonly, chat_request.conversation_id),
            timeout=60.0
        )
        
        # Priority 10: Audit logging (needs writeable db connection)
        await audit_log(db_write, username, chat_request.query, response.status)
        
        logger.info(f"Chat response status: {response.status}, tools: {response.tools_used}")
        return response
        
    except asyncio.TimeoutError:
        logger.error(f"Timeout processing query for user {username}")
        # Log timeout to audit
        await audit_log(db_write, username, chat_request.query, "timeout")
        return ChatResponse(
            status="error",
            intent="unknown",
            summary="The request timed out. The LLM took too long to respond. Please try a simpler query.",
            tools_used=[],
            data=[]
        )
    except ValidationError as e:
        logger.warning(f"Validation error: {e}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"status": "error", "message": "Invalid query format"}
        )
    except Exception as e:
        logger.error(f"Unexpected error processing query: {e}", exc_info=True)
        return ChatResponse(
            status="error",
            intent="unknown",
            summary="An unexpected error occurred while processing your request. Please check the backend logs.",
            tools_used=[],
            data=[]
        )
