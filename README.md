# Agentic AI SOC Assistant

An Agentic AI Assistant built for SOC (Security Operations Center) analysts to query cybersecurity event data using natural language. 

The application uses **FastAPI**, **SQLite**, and **Ollama (Local LLM)** to classify natural-language intents, map them to predefined tool parameters, and safely execute structured SQL queries on honeypot data.

---

## 1. Project Overview
This project fulfills the requirements of the Agentic AI Intern Assessment. It imports JSON log datasets (SSH, FTP, HTTP, RDP, Octopus, SQLi, and Binary Analytics) into an SQLite database. It provides an authenticated natural-language API that allows SOC analysts to query the data safely using an AI agent orchestrator.

### Features
- **Data Import Utility**: Normalizes and imports JSON log files into a relational schema.
- **Natural-Language Query Interface**: Accepts unstructured queries and returns structured JSON responses with intent, tools used, data, and an AI-generated summary.
- **Dual-Layer Prompt Injection Protection**: Uses the LLM as the primary detector and Regex as the secondary fallback for destructive commands.
- **Graceful Data Handling**: Safely reports when queried data or fields are missing without hallucinating.
- **Multi-Step Workflows**: Handles compound queries like "Find the top attacker and investigate their IP".
- **Security-First Architecture**: 
  - Parameterized SQL (prevents SQL injection).
  - SQLite C-API level `set_authorizer` (prevents DDL/DML execution).
  - JWT Authentication + bcrypt password hashing.
  - Rate limiting with `slowapi`.

---

## 2. Technology Stack
- **Language**: Python 3.13
- **Framework**: FastAPI (async API)
- **Database**: SQLite (via `aiosqlite`) - Zero-configuration SQL DB.
- **LLM Engine**: Ollama (Running locally with `llama3.2:3b` or `mistral:7b`)
- **Authentication**: JWT (`python-jose`) + bcrypt
- **Testing**: Pytest + httpx
- **Rate Limiting**: slowapi

---

## 3. Setup Instructions

### Prerequisites
1. Python 3.10+
2. [Ollama](https://ollama.com/) installed and running locally.

### Installation
1. Clone the repository and navigate into it.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Pull the Ollama model:
   ```bash
   ollama pull llama3.2:3b
   ```
4. Copy the environment variables:
   ```bash
   cp .env.example .env
   ```

### 4. Data Import
Use the provided script to import the `.json` files from the `data/` directory into the SQLite database (`soc_assistant.db`).
```bash
python scripts/import_data.py --data-dir ./data
```
*Note: The script creates the schema and indexes automatically.*

### 5. Running the Application
Start the FastAPI server:
```bash
uvicorn app.main:app --reload
```
The API will be available at `http://127.0.0.1:8000`. You can view the interactive Swagger docs at `http://127.0.0.1:8000/docs`.

---

## 6. Authentication Approach
The application uses **JWT (JSON Web Tokens)** for stateless authentication.
- Users must first register via `/api/v1/auth/register`.
- Users log in via `/api/v1/auth/login` to receive an `access_token` (valid for 30 minutes).
- The chat endpoint (`/api/v1/chat`) requires this token in the `Authorization: Bearer <token>` header.
- Passwords are encrypted in the database using `bcrypt`.

---

## 7. Environment Variables
Stored in `.env`:
- `DATABASE_URL`: Path to the SQLite database (e.g., `soc_assistant.db`).
- `JWT_SECRET_KEY`: Secret used for signing JWTs.
- `JWT_ALGORITHM`: Token signing algorithm (e.g., `HS256`).
- `JWT_EXPIRY_MINUTES`: Token validity duration (default 30).
- `OLLAMA_BASE_URL`: URL to your local Ollama instance (default `http://localhost:11434`).
- `OLLAMA_MODEL`: LLM model name (default `llama3.2:3b`).

---

## 8. Database Structure
The application uses **SQLite** for relational querying.
The schema consists of seven tables mapped from the JSON datasets:
1. `ssh_logs`
2. `ftp_logs`
3. `https_logs`
4. `rdp_logs`
5. `sqli_logs`
6. `octopus_logs`
7. `binaries_analytics`

**Common Columns**: `id`, `trace_id`, `decoy_zone`, `ip_type`, `protocol`, `honeypot_name`, `decoy_name`, `source_ip`, `dest_ip`, `dest_port`, `timestamp`, `logline`, `payload`.
**Indexes**: Added on `source_ip` (or `src_ip`), `timestamp`, and `username` to optimize lookup queries.

---

## 9. Agent Tools
The agent orchestrator routes user intents to seven primary tools:
1. `get_top_attackers`: Uses a `UNION ALL` aggregation to identify the most active IPs.
2. `investigate_ip`: Scans all tables for a specific IP and compiles timestamps, usernames, and protocols.
3. `get_protocol_summary`: Aggregates the total number of events per protocol.
4. `search_events`: Executes filtered lookups (e.g., by username, time, or IP) with limit enforcement.
5. `get_mitre_mapping`: Retrieves MITRE ATT&CK technique details.
6. `search_binaries`: Searches binary analytics logs for malware and suspicious files.
7. `get_attack_timeline`: Reconstructs a chronological timeline of attack events.

---

## 10. API Usage & Example Queries

### Authentication
```bash
# Register
curl -X POST http://127.0.0.1:8000/api/v1/auth/register -H "Content-Type: application/json" -d '{"username": "analyst1", "password": "securepassword123"}'

# Login
curl -X POST http://127.0.0.1:8000/api/v1/auth/login -H "Content-Type: application/json" -d '{"username": "analyst1", "password": "securepassword123"}'
```

### Chat Queries
```bash
# Example 1: Top Attackers
curl -X POST http://127.0.0.1:8000/api/v1/chat \
  -H "Authorization: Bearer <YOUR_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"query": "Show the top five attacking IP addresses"}'

# Example 2: Unavailable Data Handling
curl -X POST http://127.0.0.1:8000/api/v1/chat \
  -H "Authorization: Bearer <YOUR_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"query": "Search for username root in HTTPS logs"}'
# (Will gracefully report that username does not exist in HTTPS logs)
```

---

## 11. Working Demonstration
- **Video Walkthrough**: [Insert Link to Demo Video Here] *(Add your unlisted YouTube/Loom link before submitting)*
- **Local Interactive UI**: Run `docker-compose up --build` and navigate to `http://localhost:8501`. The Streamlit application provides a fully functional demonstration of the chat interface, MITRE badges, data tables, and CSV/JSON export tools.

---

## 12. Security Controls
1. **Read-Only Database Enforcement**: Chat queries execute on a separate connection with `PRAGMA query_only = ON`. 
2. **SQLite Authorizer**: Blocks `ATTACH`, `CREATE`, `DROP`, `DELETE` at the C-API level as a defense-in-depth measure.
3. **Dual-Layer Prompt Injection**: The LLM safely classifies destructive intents, backed up by strict Regex heuristics.
4. **Parameterized SQL**: No LLM-generated raw SQL is ever executed. Tools exclusively use parameter bindings (`?`).
5. **Rate Limiting**: `slowapi` prevents brute forcing.
6. **Input Validation**: Pydantic models validate regex structures (IP addresses, username strings) and boundaries (limit max 100).
7. **Audit Logging**: All queries and their outcome statuses are logged into `audit_log`.

---

## 13. Known Limitations
- The intent classifier relies on the speed of the local Ollama LLM. Summarization may take ~2-5 seconds depending on hardware.
- Time range filtering relies on the LLM parsing strings into timestamp parameters correctly, which isn't currently strictly bound to a strict date parser format (relies on SQL text comparisons).
- Missing data queries return a "graceful limitation" notice, but the LLM summary generation depends on the model's instruction adherence.
