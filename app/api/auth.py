import logging
from typing import Any, Dict
from fastapi import APIRouter, Depends, HTTPException, status, Request
import aiosqlite

from app.models.schemas import LoginRequest, UserCreate, TokenResponse
from app.security.authentication import hash_password, verify_password, create_access_token
from app.database.client import get_readonly_db, get_db
from app.limiter import limiter

logger = logging.getLogger(__name__)
router = APIRouter()

@router.post("/api/v1/auth/register", response_model=Dict[str, Any])
@limiter.limit("10/minute")
async def register(
    request: Request,
    user_data: UserCreate,
    db: aiosqlite.Connection = Depends(get_db)
):
    logger.info(f"Registration attempt for user: {user_data.username}")
    
    try:
        # Check if exists
        async with db.execute("SELECT id FROM users WHERE username = ?", (user_data.username,)) as cursor:
            if await cursor.fetchone():
                logger.warning(f"Registration failed - user exists: {user_data.username}")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"status": "error", "message": "Username already registered"}
                )
        
        hashed = hash_password(user_data.password)
        await db.execute("INSERT INTO users (username, hashed_password) VALUES (?, ?)", (user_data.username, hashed))
        await db.commit()
        
        logger.info(f"Successfully registered user: {user_data.username}")
        return {"status": "success", "message": "User registered successfully"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Registration error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"status": "error", "message": "Internal server error"}
        )

@router.post("/api/v1/auth/login", response_model=TokenResponse)
@limiter.limit("5/minute")
async def login(
    request: Request,
    login_data: LoginRequest,
    db: aiosqlite.Connection = Depends(get_readonly_db)
):
    logger.info(f"Login attempt for user: {login_data.username}")
    
    try:
        async with db.execute("SELECT id, username, hashed_password FROM users WHERE username = ?", (login_data.username,)) as cursor:
            user = await cursor.fetchone()
            
        if not user or not verify_password(login_data.password, user['hashed_password']):
            logger.warning(f"Failed login for user: {login_data.username}")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"status": "error", "message": "Incorrect username or password"},
                headers={"WWW-Authenticate": "Bearer"},
            )
            
        access_token = create_access_token(data={"sub": user['username']})
        logger.info(f"Successful login for user: {login_data.username}")
        return {"access_token": access_token, "token_type": "bearer"}
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Login error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"status": "error", "message": "Internal server error"}
        )
