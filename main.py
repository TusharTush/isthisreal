"""
Is This Real? — FastAPI backend

Run locally:
    pip install fastapi uvicorn
    python -m uvicorn main:app --reload

API tester: http://127.0.0.1:8000/docs
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from scam_detector import analyze_text

app = FastAPI(title="Is This Real? API", version="0.2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class CheckRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000)


class SignalOut(BaseModel):
    category: str
    points: int


class CheckResponse(BaseModel):
    score: int
    verdict: str
    top_reason: str
    language_detected: str
    signals: list[SignalOut]


@app.get("/")
def root():
    return {"status": "ok", "service": "Is This Real? API v0.2"}


@app.post("/check", response_model=CheckResponse)
def check_text(payload: CheckRequest):
    result = analyze_text(payload.text)
    return CheckResponse(
        score=result.score,
        verdict=result.verdict,
        top_reason=result.top_reason,
        language_detected=result.language_detected,
        signals=[SignalOut(category=s.category, points=s.points) for s in result.signals],
    )