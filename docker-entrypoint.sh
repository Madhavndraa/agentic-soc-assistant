#!/bin/bash
set -e

# Check if the database needs to be initialized/imported
if [ ! -f "/app/soc_assistant.db" ]; then
    echo "Database not found. Running data import..."
    python /app/scripts/import_data.py
else
    echo "Database exists. Skipping import."
fi

# Start FastAPI backend in background
echo "Starting FastAPI server on port 8000..."
uvicorn app.main:app --host 0.0.0.0 --port 8000 &

# Wait a moment for the API to be ready
sleep 3

# Start Streamlit frontend
echo "Starting Streamlit UI on port 8501..."
exec streamlit run streamlit_app.py --server.port 8501 --server.address 0.0.0.0 --server.headless true
