import json
import io
import csv
from typing import Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from app.security.authentication import get_current_user

router = APIRouter()

class ExportRequest(BaseModel):
    query: str = ""
    export_format: str = "json"
    intent: str = ""
    tools_used: list = []
    data: list = []
    summary: str = ""
    mitre_mapping: dict = None

@router.post("/api/v1/export")
async def export_report(
    request: ExportRequest,
    current_user: Dict[str, Any] = Depends(get_current_user)
):
    if request.export_format not in ["json", "csv"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid export format. Must be 'json' or 'csv'."
        )
        
    if request.export_format == "json":
        report = {
            "metadata": {
                "user": current_user.get("username"),
                "query": request.query,
                "intent": request.intent,
                "tools_used": request.tools_used
            },
            "summary": request.summary,
            "mitre_mapping": request.mitre_mapping,
            "data": request.data
        }
        
        json_str = json.dumps(report, indent=2)
        response = StreamingResponse(iter([json_str]), media_type="application/json")
        response.headers["Content-Disposition"] = "attachment; filename=soc_report.json"
        return response
        
    else:  # csv
        if not request.data:
            raise HTTPException(status_code=400, detail="No data to export to CSV")
            
        stream = io.StringIO()
        
        flat_data = []
        for row in request.data:
            flat_row = {}
            for k, v in row.items():
                if isinstance(v, (dict, list)):
                    flat_row[k] = json.dumps(v)
                else:
                    flat_row[k] = str(v) if v is not None else ""
            flat_data.append(flat_row)
            
        if flat_data:
            keys = list(flat_data[0].keys())
            writer = csv.DictWriter(stream, fieldnames=keys)
            writer.writeheader()
            writer.writerows(flat_data)
            
        response = StreamingResponse(iter([stream.getvalue()]), media_type="text/csv")
        response.headers["Content-Disposition"] = "attachment; filename=soc_report.csv"
        return response
