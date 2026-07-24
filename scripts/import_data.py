import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

# Add project root to sys.path to import from app
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.database.client import db_client
from app.config import settings
import aiosqlite

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)
logger = logging.getLogger(__name__)

def parse_record(record: dict) -> dict:
    """Flatten and parse a single JSON record."""
    parsed = {}
    
    # ID
    if '_id' in record:
        _id = record['_id']
        parsed['id'] = _id.get('$oid') if isinstance(_id, dict) else _id
    
    # Common direct fields
    for field in ['trace_id', 'decoy_zone', 'ip_type', 'protocol', 'honeypot_name', 'decoy_name', 'logline', 'payload']:
        if field in record:
            parsed[field] = record[field]
    
    # Timestamp
    if 'timestamp' in record:
        ts = record['timestamp']
        parsed['timestamp'] = ts.get('$date') if isinstance(ts, dict) else ts
    
    # Public (source/dest)
    if 'public' in record and isinstance(record['public'], dict) and record['public']:
        public = record['public']
        src = public.get('source', {})
        if isinstance(src, dict):
            if 'ip' in src: parsed['source_ip'] = src['ip']
            if 'latitude' in src: parsed['source_lat'] = src['latitude']
            if 'longitude' in src: parsed['source_lon'] = src['longitude']
            fs = src.get('fraud_score', {})
            if isinstance(fs, dict):
                if 'score' in fs: parsed['fraud_score'] = fs['score']
                if 'is_vpn' in fs: parsed['is_vpn'] = fs['is_vpn']
                if 'is_tor' in fs: parsed['is_tor'] = fs['is_tor']
                if 'is_proxy' in fs: parsed['is_proxy'] = fs['is_proxy']
                if 'is_bot' in fs: parsed['is_bot'] = fs['is_bot']
        
        dst = public.get('destination', {})
        if isinstance(dst, dict):
            if 'ip' in dst: parsed['dest_ip'] = dst['ip']
            if 'port' in dst:
                ports = dst['port']
                parsed['dest_port'] = ports[0] if ports and isinstance(ports, list) else ports

    # MITRE
    if 'mitre' in record and isinstance(record['mitre'], dict) and record['mitre']:
        mitre = record['mitre']
        if 'attack_type' in mitre: parsed['mitre_attack_type'] = mitre['attack_type']
        if 'mitre_ttp' in mitre: parsed['mitre_ttps'] = json.dumps(mitre['mitre_ttp'])
        
    # Protocol-specific fields
    for field in ['username', 'password', 'connection_status', 'command', 'command_status',
                  'ftp_action', 'ftp_path', 'ftp_filename',
                  'http_request', 'http_version', 'response_code', 'response_status', 'user_agent',
                  'machine_name', 'port',
                  'src_port', 'dest_port', 'bistream_in', 'bistream_out',
                  'md5_hash', 'filename', 'domain', 'url', 'src_ip']:
        if field in record:
            parsed[field] = record[field]
            
    return parsed

async def insert_records(db: aiosqlite.Connection, table: str, records: list[dict]) -> int:
    """Insert parsed records into the specified table."""
    if not records:
        return 0
        
    success_count = 0
    for record in records:
        parsed = parse_record(record)
        columns = ', '.join(parsed.keys())
        placeholders = ', '.join(['?'] * len(parsed))
        values = tuple(parsed.values())
        
        query = f"INSERT OR IGNORE INTO {table} ({columns}) VALUES ({placeholders})"
        try:
            await db.execute(query, values)
            success_count += 1
        except Exception as e:
            logger.error(f"Error inserting record into {table}: {e}")
            
    await db.commit()
    return success_count

async def main(data_dir: str):
    await db_client.init_schema()
    
    file_table_mapping = {
        'logs.ftp_logs.json': 'ftp_logs',
        'logs.https_logs.json': 'https_logs',
        'logs.octopus_logs.json': 'octopus_logs',
        'logs.rdp_logs.json': 'rdp_logs',
        'logs.sqli_logs.json': 'sqli_logs',
        'logs.ssh_logs.json': 'ssh_logs',
        'system.binaries_analytics.json': 'binaries_analytics'
    }
    
    async for db in db_client.get_db():
        for filename, table in file_table_mapping.items():
            filepath = Path(data_dir) / filename
            if not filepath.exists():
                logger.warning(f"File not found: {filepath}")
                continue
                
            logger.info(f"Importing {filename} into table {table}...")
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    
                if not isinstance(data, list):
                    logger.error(f"Expected list of dicts in {filename}, got {type(data)}")
                    continue
                    
                count = await insert_records(db, table, data)
                logger.info(f"Successfully imported {count} records into {table}.")
            except Exception as e:
                logger.error(f"Error processing {filename}: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Import data into SQLite")
    parser.add_argument("--data-dir", type=str, default="./data", help="Directory containing JSON files")
    args = parser.parse_args()
    
    asyncio.run(main(args.data_dir))
