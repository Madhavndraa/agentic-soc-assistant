import logging
import sqlite3
import aiosqlite
from typing import AsyncGenerator

from app.config import settings

logger = logging.getLogger(__name__)

# PRIORITY 8: Defense-in-depth authorizer
def _readonly_authorizer(action_code: int, arg1: str | None, arg2: str | None, db_name: str | None, trigger: str | None) -> int:
    """Block ATTACH, DETACH, CREATE, DROP, ALTER at SQLite C-API level."""
    BLOCKED = {
        sqlite3.SQLITE_ATTACH,
        sqlite3.SQLITE_DETACH,
        sqlite3.SQLITE_CREATE_TABLE,
        sqlite3.SQLITE_CREATE_INDEX,
        sqlite3.SQLITE_DROP_TABLE,
        sqlite3.SQLITE_DROP_INDEX,
        sqlite3.SQLITE_ALTER_TABLE,
        sqlite3.SQLITE_CREATE_VIEW,
        sqlite3.SQLITE_DROP_VIEW,
        sqlite3.SQLITE_CREATE_TRIGGER,
        sqlite3.SQLITE_DROP_TRIGGER,
        sqlite3.SQLITE_INSERT,
        sqlite3.SQLITE_UPDATE,
        sqlite3.SQLITE_DELETE,
    }
    if action_code in BLOCKED:
        logger.warning(f"Blocked SQL action code {action_code} on {arg1}")
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK

class DatabaseClient:
    def __init__(self, database_url: str):
        self.database_url = database_url

    async def get_db(self) -> AsyncGenerator[aiosqlite.Connection, None]:
        """Get a writeable database connection (for data import)."""
        logger.debug("Opening writeable database connection")
        db = await aiosqlite.connect(self.database_url)
        db.row_factory = aiosqlite.Row
        try:
            yield db
        finally:
            logger.debug("Closing writeable database connection")
            await db.close()

    async def get_readonly_db(self) -> AsyncGenerator[aiosqlite.Connection, None]:
        """Get a read-only database connection with authorizer for agent tools."""
        logger.debug("Opening read-only database connection")
        db = await aiosqlite.connect(self.database_url)
        db.row_factory = aiosqlite.Row
        
        # PRAGMA query_only = ON
        await db.execute("PRAGMA query_only = ON;")
        
        # set_authorizer callback
        await db.set_authorizer(_readonly_authorizer)

        try:
            yield db
        finally:
            logger.debug("Closing read-only database connection")
            await db.close()

    async def init_schema(self) -> None:
        """Initialize tables and indexes."""
        logger.info("Initializing database schema")
        async with aiosqlite.connect(self.database_url) as db:
            # Users table
            await db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    hashed_password TEXT NOT NULL
                )
            """)

            # Audit Log table (PRIORITY 10)
            await db.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    username TEXT,
                    query TEXT,
                    status TEXT
                )
            """)

            # Log tables
            common_cols = """
                id TEXT PRIMARY KEY,
                trace_id TEXT,
                decoy_zone TEXT,
                ip_type TEXT,
                protocol TEXT,
                honeypot_name TEXT,
                decoy_name TEXT,
                source_ip TEXT,
                source_lat TEXT,
                source_lon TEXT,
                dest_ip TEXT,
                dest_port INTEGER,
                fraud_score TEXT,
                is_vpn BOOLEAN,
                is_tor BOOLEAN,
                is_proxy BOOLEAN,
                is_bot BOOLEAN,
                logline TEXT,
                payload TEXT,
                timestamp DATETIME,
                mitre_attack_type TEXT,
                mitre_ttps TEXT
            """

            await db.execute(f"CREATE TABLE IF NOT EXISTS ssh_logs ({common_cols}, username TEXT, password TEXT, connection_status TEXT, command TEXT, command_status TEXT)")
            await db.execute(f"CREATE TABLE IF NOT EXISTS ftp_logs ({common_cols}, username TEXT, password TEXT, ftp_action TEXT, ftp_path TEXT, ftp_filename TEXT, connection_status TEXT)")
            await db.execute(f"CREATE TABLE IF NOT EXISTS https_logs ({common_cols}, http_request TEXT, http_version TEXT, response_code TEXT, response_status TEXT, user_agent TEXT)")
            await db.execute(f"CREATE TABLE IF NOT EXISTS rdp_logs ({common_cols}, username TEXT, password TEXT, machine_name TEXT, port INTEGER, connection_status TEXT)")
            await db.execute(f"CREATE TABLE IF NOT EXISTS sqli_logs ({common_cols}, http_request TEXT, http_version TEXT, response_code TEXT, response_status TEXT, user_agent TEXT)")
            await db.execute(f"CREATE TABLE IF NOT EXISTS octopus_logs ({common_cols}, src_port INTEGER, bistream_in TEXT, bistream_out TEXT)")
            
            await db.execute("""
                CREATE TABLE IF NOT EXISTS binaries_analytics (
                    id TEXT PRIMARY KEY,
                    trace_id TEXT,
                    decoy_zone TEXT,
                    logline TEXT,
                    timestamp DATETIME,
                    protocol TEXT,
                    decoy_name TEXT,
                    honeypot_name TEXT,
                    honeytoken_name TEXT,
                    md5_hash TEXT,
                    filename TEXT,
                    domain TEXT,
                    url TEXT,
                    src_ip TEXT,
                    source_ip TEXT,
                    source_lat TEXT,
                    source_lon TEXT,
                    dest_ip TEXT,
                    fraud_score TEXT,
                    is_vpn BOOLEAN,
                    is_tor BOOLEAN,
                    is_proxy BOOLEAN,
                    is_bot BOOLEAN,
                    src_port INTEGER,
                    dest_port INTEGER,
                    ip_type TEXT
                )
            """)

            # PRIORITY 7: Indexes for performance
            tables_with_source_ip = ["ssh_logs", "ftp_logs", "https_logs", "rdp_logs", "sqli_logs", "octopus_logs", "binaries_analytics"]
            for table in tables_with_source_ip:
                col = "src_ip" if table == "binaries_analytics" else "source_ip"
                await db.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_source_ip ON {table}({col})")
                await db.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_timestamp ON {table}(timestamp)")

            await db.execute("CREATE INDEX IF NOT EXISTS idx_ssh_username ON ssh_logs(username)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_ftp_username ON ftp_logs(username)")
            await db.execute("CREATE INDEX IF NOT EXISTS idx_rdp_username ON rdp_logs(username)")

            await db.commit()

db_client = DatabaseClient(settings.database_url)

async def get_readonly_db() -> AsyncGenerator[aiosqlite.Connection, None]:
    async for db in db_client.get_readonly_db():
        yield db

async def get_db() -> AsyncGenerator[aiosqlite.Connection, None]:
    async for db in db_client.get_db():
        yield db
