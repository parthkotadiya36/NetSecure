from fastapi import APIRouter
from backend.app.schemas.api import HealthResponse

router = APIRouter()

@router.get("/health", response_model=HealthResponse)
def health_check():
    return HealthResponse(status="ok", service="NetSecure Backend")
