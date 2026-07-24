import logging
from typing import Any, List, Dict, Tuple, Optional
import aiosqlite

logger = logging.getLogger(__name__)

ALLOWED_TABLES: List[str] = [
    "ssh_logs", "ftp_logs", "https_logs", "rdp_logs",
    "sqli_logs", "octopus_logs", "binaries_analytics",
]


async def get_top_attackers(
    db: aiosqlite.Connection,
    limit: int = 5,
    protocol: Optional[str] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None,
) -> Dict[str, Any]:
    """Return the most active source IPs across all log tables."""
    logger.info(f"Executing get_top_attackers(limit={limit}, protocol={protocol})")
    
    tables: List[str] = ["ssh_logs", "ftp_logs", "https_logs", "rdp_logs", "sqli_logs", "octopus_logs", "binaries_analytics"]
    
    query_parts: List[str] = []
    params: List[Any] = []
    
    for table in tables:
        ip_col = "src_ip" if table == "binaries_analytics" else "source_ip"
        
        where_clauses: List[str] = [f"{ip_col} IS NOT NULL"]
        if protocol:
            where_clauses.append("protocol = ?")
            params.append(protocol)
        if time_start:
            where_clauses.append("timestamp >= ?")
            params.append(time_start)
        if time_end:
            where_clauses.append("timestamp <= ?")
            params.append(time_end)
            
        where_stmt = " AND ".join(where_clauses)
        query_parts.append(f"SELECT {ip_col} as source_ip, protocol, '{table}' as dataset FROM {table} WHERE {where_stmt}")

    full_query: str = f"""
        SELECT source_ip, COUNT(*) as event_count
        FROM ({" UNION ALL ".join(query_parts)})
        GROUP BY source_ip
        ORDER BY event_count DESC
        LIMIT ?
    """
    params.append(limit)
    
    try:
        async with db.execute(full_query, params) as cursor:
            rows = await cursor.fetchall()
            data: List[Dict[str, Any]] = [dict(row) for row in rows]
            
            return {
                "tool": "get_top_attackers",
                "data": data,
                "metadata": {
                    "tables_searched": tables,
                    "fields_requested": ["limit", "protocol", "time_start", "time_end"],
                    "fields_available": True
                }
            }
    except Exception as e:
        logger.error(f"Database error in get_top_attackers: {e}", exc_info=True)
        raise

async def investigate_ip(
    db: aiosqlite.Connection,
    ip_address: str
) -> Dict[str, Any]:
    """Search for an IP address across all log collections."""
    logger.info(f"Executing investigate_ip(ip_address={ip_address})")
    
    tables: List[str] = ["ssh_logs", "ftp_logs", "https_logs", "rdp_logs", "sqli_logs", "octopus_logs", "binaries_analytics"]
    
    results: Dict[str, Any] = {
        "ip_address": ip_address,
        "total_events": 0,
        "datasets": {},
        "usernames": set(),
        "protocols": set(),
        "first_seen": None,
        "last_seen": None
    }
    
    tables_searched: List[str] = []
    
    for table in tables:
        ip_col = "src_ip" if table == "binaries_analytics" else "source_ip"
        
        # Check if table exists (in case schema is incomplete)
        try:
            # Query for counts and basic info
            query = f"""
                SELECT 
                    COUNT(*) as count,
                    MIN(timestamp) as first_seen,
                    MAX(timestamp) as last_seen,
                    GROUP_CONCAT(DISTINCT protocol) as protocols
                FROM {table}
                WHERE {ip_col} = ?
            """
            async with db.execute(query, (ip_address,)) as cursor:
                row = await cursor.fetchone()
                if row and row['count'] > 0:
                    tables_searched.append(table)
                    results["total_events"] += row['count']
                    results["datasets"][table] = row['count']
                    
                    if row['protocols']:
                        results["protocols"].update(row['protocols'].split(','))
                        
                    # Update timestamps
                    if row['first_seen']:
                        if not results["first_seen"] or row['first_seen'] < results["first_seen"]:
                            results["first_seen"] = row['first_seen']
                    if row['last_seen']:
                        if not results["last_seen"] or row['last_seen'] > results["last_seen"]:
                            results["last_seen"] = row['last_seen']

            # Extract usernames if applicable
            if table in ["ssh_logs", "ftp_logs", "rdp_logs"]:
                user_query = f"SELECT DISTINCT username FROM {table} WHERE {ip_col} = ? AND username IS NOT NULL"
                async with db.execute(user_query, (ip_address,)) as user_cursor:
                    user_rows = await user_cursor.fetchall()
                    for r in user_rows:
                        if r['username']:
                            results["usernames"].add(r['username'])
        except Exception as e:
            logger.warning(f"Error querying table {table} for IP investigation: {e}")

    results["usernames"] = list(results["usernames"])
    results["protocols"] = list(results["protocols"])

    return {
        "tool": "investigate_ip",
        "data": [results] if results["total_events"] > 0 else [],
        "metadata": {
            "tables_searched": tables,
            "fields_requested": ["ip_address"],
            "fields_available": True
        }
    }

async def get_protocol_summary(
    db: aiosqlite.Connection
) -> Dict[str, Any]:
    """Get event counts grouped by protocol."""
    logger.info("Executing get_protocol_summary()")
    
    tables: List[str] = ["ssh_logs", "ftp_logs", "https_logs", "rdp_logs", "sqli_logs", "octopus_logs", "binaries_analytics"]
    
    query_parts: List[str] = []
    for table in tables:
        query_parts.append(f"SELECT protocol, COUNT(*) as count FROM {table} WHERE protocol IS NOT NULL GROUP BY protocol")
        
    full_query: str = f"""
        SELECT protocol, SUM(count) as total_events
        FROM ({" UNION ALL ".join(query_parts)})
        GROUP BY protocol
        ORDER BY total_events DESC
    """
    
    try:
        async with db.execute(full_query) as cursor:
            rows = await cursor.fetchall()
            data: List[Dict[str, Any]] = [dict(row) for row in rows]
            
            return {
                "tool": "get_protocol_summary",
                "data": data,
                "metadata": {
                    "tables_searched": tables,
                    "fields_requested": [],
                    "fields_available": True
                }
            }
    except Exception as e:
        logger.error(f"Database error in get_protocol_summary: {e}", exc_info=True)
        raise

async def get_mitre_summary(
    db: aiosqlite.Connection,
    limit: int = 10,
    protocol: Optional[str] = None,
    ip_address: Optional[str] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None,
) -> Dict[str, Any]:
    """Get MITRE ATT&CK mapping summary across tables."""
    logger.info("Executing get_mitre_summary()")
    
    tables: List[str] = ["ssh_logs", "ftp_logs", "https_logs", "rdp_logs", "sqli_logs", "octopus_logs"]
    
    query_parts: List[str] = []
    params: List[Any] = []
    
    for table in tables:
        where_clauses: List[str] = ["mitre_attack_type IS NOT NULL", "mitre_ttps IS NOT NULL"]
        
        if protocol:
            where_clauses.append("protocol = ?")
            params.append(protocol)
        if ip_address:
            where_clauses.append("source_ip = ?")
            params.append(ip_address)
        if time_start:
            where_clauses.append("timestamp >= ?")
            params.append(time_start)
        if time_end:
            where_clauses.append("timestamp <= ?")
            params.append(time_end)
            
        where_stmt = " AND ".join(where_clauses)
        query_parts.append(f"SELECT mitre_attack_type, mitre_ttps, protocol FROM {table} WHERE {where_stmt}")
        
    full_query: str = f"""
        SELECT mitre_attack_type, mitre_ttps, COUNT(*) as event_count, GROUP_CONCAT(DISTINCT protocol) as protocols
        FROM ({" UNION ALL ".join(query_parts)})
        GROUP BY mitre_attack_type, mitre_ttps
        ORDER BY event_count DESC
        LIMIT ?
    """
    params.append(limit)
    
    try:
        async with db.execute(full_query, params) as cursor:
            rows = await cursor.fetchall()
            data: List[Dict[str, Any]] = [dict(row) for row in rows]
            
            return {
                "tool": "get_mitre_mapping",
                "data": data,
                "metadata": {
                    "tables_searched": tables,
                    "fields_requested": ["protocol", "ip_address", "time_start", "time_end"],
                    "fields_available": True
                }
            }
    except Exception as e:
        logger.error(f"Database error in get_mitre_summary: {e}", exc_info=True)
        raise

async def search_binaries(
    db: aiosqlite.Connection,
    limit: int = 5,
    hash_value: Optional[str] = None,
    filename: Optional[str] = None,
    domain: Optional[str] = None,
    ip_address: Optional[str] = None
) -> Dict[str, Any]:
    """Search for binary/malware analytics data."""
    logger.info("Executing search_binaries()")
    
    where_clauses: List[str] = ["1=1"]
    params: List[Any] = []
    
    if hash_value:
        where_clauses.append("md5_hash = ?")
        params.append(hash_value)
    if filename:
        where_clauses.append("filename = ?")
        params.append(filename)
    if domain:
        where_clauses.append("domain = ?")
        params.append(domain)
    if ip_address:
        where_clauses.append("src_ip = ?")
        params.append(ip_address)
        
    where_stmt = " AND ".join(where_clauses)
    # the frontend expects 'source_ip' sometimes, so alias src_ip to source_ip
    query = f"""
        SELECT 
            md5_hash, 
            filename, 
            domain, 
            url, 
            src_ip as source_ip,
            timestamp, 
            protocol
        FROM binaries_analytics 
        WHERE {where_stmt}
        ORDER BY timestamp DESC
        LIMIT ?
    """
    params.append(limit)
    
    try:
        async with db.execute(query, params) as cursor:
            rows = await cursor.fetchall()
            data: List[Dict[str, Any]] = [dict(row) for row in rows]
            
            return {
                "tool": "search_binaries",
                "data": data,
                "metadata": {
                    "tables_searched": ["binaries_analytics"],
                    "fields_requested": ["hash_value", "filename", "domain", "ip_address"],
                    "fields_available": True
                }
            }
    except Exception as e:
        logger.error(f"Database error in search_binaries: {e}", exc_info=True)
        raise

async def get_attack_timeline(
    db: aiosqlite.Connection,
    limit: int = 50,
    ip_address: Optional[str] = None,
    protocol: Optional[str] = None
) -> Dict[str, Any]:
    """Get complete activity timeline for an IP address across all tables."""
    logger.info(f"Executing get_attack_timeline(ip={ip_address})")
    
    tables: List[str] = ["ssh_logs", "ftp_logs", "https_logs", "rdp_logs", "sqli_logs", "octopus_logs"]
    
    query_parts: List[str] = []
    params: List[Any] = []
    
    for table in tables:
        where_clauses: List[str] = ["1=1"]
        
        if ip_address:
            where_clauses.append("source_ip = ?")
            params.append(ip_address)
        if protocol:
            where_clauses.append("protocol = ?")
            params.append(protocol)
            
        where_stmt = " AND ".join(where_clauses)
        
        query_parts.append(f"""
            SELECT 
                timestamp,
                protocol,
                '{table}' as event_source,
                mitre_attack_type as event_type,
                mitre_ttps
            FROM {table} 
            WHERE {where_stmt}
        """)
    
    # Also include binaries_analytics (different IP column name)
    bin_where: List[str] = ["1=1"]
    if ip_address:
        bin_where.append("src_ip = ?")
        params.append(ip_address)
    if protocol:
        bin_where.append("protocol = ?")
        params.append(protocol)
    bin_where_stmt = " AND ".join(bin_where)
    query_parts.append(f"""
        SELECT 
            timestamp,
            protocol,
            'binaries_analytics' as event_source,
            'binary_download' as event_type,
            '' as mitre_ttps
        FROM binaries_analytics 
        WHERE {bin_where_stmt}
    """)
        
    full_query = f"""
        SELECT *
        FROM ({" UNION ALL ".join(query_parts)})
        ORDER BY timestamp ASC
        LIMIT ?
    """
    params.append(limit)
    
    try:
        async with db.execute(full_query, params) as cursor:
            rows = await cursor.fetchall()
            data: List[Dict[str, Any]] = [dict(row) for row in rows]
            
            return {
                "tool": "get_attack_timeline",
                "data": data,
                "metadata": {
                    "tables_searched": tables + ["binaries_analytics"],
                    "fields_requested": ["ip_address", "protocol"],
                    "fields_available": True
                }
            }
    except Exception as e:
        logger.error(f"Database error in get_attack_timeline: {e}", exc_info=True)
        raise

async def search_events(
    db: aiosqlite.Connection,
    limit: int = 5,
    ip_address: Optional[str] = None,
    username: Optional[str] = None,
    protocol: Optional[str] = None,
    dataset: Optional[str] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None
) -> Dict[str, Any]:
    """Search for specific events with filters."""
    logger.info(f"Executing search_events(limit={limit}, dataset={dataset})")
    
    # Validate dataset against whitelist to prevent table-name injection
    if dataset and dataset not in ALLOWED_TABLES:
        logger.warning(f"Invalid dataset requested: {dataset}")
        return {
            "tool": "search_events",
            "data": [],
            "metadata": {
                "tables_searched": [],
                "fields_requested": ["dataset"],
                "fields_unavailable": [f"dataset '{dataset}' is not a valid table"]
            }
        }
    
    tables: List[str] = [dataset] if dataset else ALLOWED_TABLES
    
    all_results: List[Dict[str, Any]] = []
    fields_unavailable: List[str] = []
    
    for table in tables:
        where_clauses: List[str] = ["1=1"]
        params: List[Any] = []
        
        ip_col = "src_ip" if table == "binaries_analytics" else "source_ip"
        
        if ip_address:
            where_clauses.append(f"{ip_col} = ?")
            params.append(ip_address)
            
        if protocol:
            where_clauses.append("protocol = ?")
            params.append(protocol)
            
        if time_start:
            where_clauses.append("timestamp >= ?")
            params.append(time_start)
            
        if time_end:
            where_clauses.append("timestamp <= ?")
            params.append(time_end)
            
        if username:
            if table in ["ssh_logs", "ftp_logs", "rdp_logs"]:
                where_clauses.append("username = ?")
                params.append(username)
            else:
                fields_unavailable.append(f"username in {table}")
                continue # Skip tables without username if username is required
                
        where_stmt = " AND ".join(where_clauses)
        query = f"SELECT * FROM {table} WHERE {where_stmt} LIMIT ?"
        
        try:
            async with db.execute(query, params + [limit]) as cursor:
                rows = await cursor.fetchall()
                for row in rows:
                    row_dict = dict(row)
                    row_dict["_table"] = table
                    all_results.append(row_dict)
        except Exception as e:
            logger.warning(f"Error querying table {table} for search_events: {e}")
            
    # Sort and slice overall results
    all_results.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    limited_results = all_results[:limit]
    
    return {
        "tool": "search_events",
        "data": limited_results,
        "metadata": {
            "tables_searched": tables,
            "fields_requested": ["ip_address", "username", "protocol", "time_start", "time_end"],
            "fields_unavailable": list(set(fields_unavailable))
        }
    }
