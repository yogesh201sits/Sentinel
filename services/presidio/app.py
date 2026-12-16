from fastapi import FastAPI
from pydantic import BaseModel
from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer

app = FastAPI(title="Sentinel Presidio Detector Service")

salary_pattern = Pattern(
    name="salary_pattern",
    regex=r"(?:₹|INR\s?|\$|USD\s?)\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?",
    score=0.9,
)
salary_recognizer = PatternRecognizer(
    supported_entity="SALARY",
    patterns=[salary_pattern],
)

api_key_pattern = Pattern(
    name="api_key_pattern",
    regex=r"\b(?:sk-(?:test|live|proj)?-[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b",
    score=0.95,
)
api_key_recognizer = PatternRecognizer(
    supported_entity="API_KEY",
    patterns=[api_key_pattern],
)

analyzer = AnalyzerEngine()
analyzer.registry.add_recognizer(salary_recognizer)
analyzer.registry.add_recognizer(api_key_recognizer)


class AnalyzeRequest(BaseModel):
    text: str
    language: str = "en"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(req: AnalyzeRequest):
    results = analyzer.analyze(text=req.text, language=req.language)
    return [
        {
            "entity_type": r.entity_type,
            "start": r.start,
            "end": r.end,
            "score": r.score,
        }
        for r in results
    ]
