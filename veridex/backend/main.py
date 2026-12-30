import logging
import os
import sys
from datetime import datetime, timezone
from uuid import uuid4
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, FileResponse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.append(BASE_DIR)

from backend.db import record_safe_feedback, configured as turso_configured
from backend.feedback_store import is_globally_safe
from backend.db import ping_db
from backend.redirects import follow_redirects, validate_url
from backend.schemas import (
    EmailScanRequest, SMSScanRequest, URLScanRequest, ReviewScanRequest,
    ScanResponse, URLChainResponse, HealthResponse, FeedbackRequest, FeedbackResponse,
)

try:
    from predict import predict_email, predict_sms, predict_url, predict_review, TRUSTED_DOMAINS, _extract_root_domain
    from url_features import extract_url_features, compute_url_risk_score
    from explainability import explain_email, explain_sms
    MODELS_LOADED = True
except Exception:
    logging.exception("Failed to load ML models or features")
    MODELS_LOADED = False

@asynccontextmanager
async def lifespan(application):
    ping_db()
    yield


app = FastAPI(lifespan=lifespan, title="Veridex API", description="Phishing and suspicious-content analysis")
origins = [value.strip() for value in os.getenv("CORS_ORIGINS", "").split(",") if value.strip()]
if origins:
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_credentials=False,
        allow_methods=["GET", "POST"], allow_headers=["Content-Type"],
    )


def determine_risk(label: str, confidence: float) -> tuple[str, int]:
    if label == "legitimate":
        return "LOW", min(30, int(confidence * 30))
    else:
        if confidence >= 0.85:
            return "CRITICAL", int(85 + (confidence - 0.85) / 0.15 * 15)
        elif confidence >= 0.70:
            return "HIGH", int(70 + (confidence - 0.70) / 0.15 * 14)
        elif confidence >= 0.50:
            return "MEDIUM", int(50 + (confidence - 0.50) / 0.20 * 19)
        else:
            return "LOW", int(30 + (confidence / 0.50) * 19)


def determine_risk_email(label: str, confidence: float) -> tuple[str, int]:
    if label == "legitimate":
        return "LOW", min(25, int(confidence * 25))
    else:
        if confidence >= 0.92:
            return "CRITICAL", int(88 + (confidence - 0.92) / 0.08 * 12)
        elif confidence >= 0.80:
            return "HIGH", int(70 + (confidence - 0.80) / 0.12 * 18)
        elif confidence >= 0.60:
            return "MEDIUM", int(45 + (confidence - 0.60) / 0.20 * 25)
        else:
            return "LOW", int(15 + (confidence / 0.60) * 29)


@app.get("/privacy", include_in_schema=False)
def privacy_policy():
    return FileResponse(os.path.join(BASE_DIR, "public", "privacy.html"), media_type="text/html")


@app.get("/health", response_model=HealthResponse)
def health_check():
    return HealthResponse(status="ok" if MODELS_LOADED else "unavailable", models_loaded=MODELS_LOADED, db_connected=ping_db())


def require_models():
    if not MODELS_LOADED:
        raise HTTPException(status_code=503, detail="Scanner is warming up. Please retry shortly.")


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def text_result(text, input_type, include_explanation=True):
    require_models()
    try:
        predictors = {"email": predict_email, "sms": predict_sms, "review": predict_review}
        result = predictors[input_type](text)
        label, confidence = result["label"], result["confidence"]
        if input_type == "review":
            level, score = determine_risk("legitimate" if label == "genuine" else "phishing", confidence)
        elif input_type == "email":
            level, score = determine_risk_email(label, confidence)
        else:
            level, score = determine_risk(label, confidence)
        keywords = result.get("top_keywords", [])
        suspicious = label not in {"legitimate", "genuine"}
        reasons = []
        if suspicious and keywords:
            reasons.append(f"Suspicious keywords detected: {', '.join(keywords)}")
        if suspicious:
            reasons.append("This message may be misleading. Check who sent it before responding." if input_type != "review" else "This review may be unreliable. Compare it with other reviews.")
        else:
            reasons.append("No clear warning signs found.")
        explanation = (explain_email(text) if input_type == "email" else explain_sms(text) if input_type == "sms" else None) if include_explanation else None
        return ScanResponse(
            input_type=input_type, label=label, confidence=confidence,
            risk_level=level, risk_score=score, reasons=reasons,
            top_keywords=keywords, explanation=explanation, scan_timestamp=timestamp(),
        )
    except HTTPException:
        raise
    except Exception:
        logging.exception("Text analysis failed")
        raise HTTPException(status_code=503, detail="Analysis is temporarily unavailable.") from None


@app.post("/scan/email", response_model=ScanResponse)
def scan_email(request: EmailScanRequest):
    require_models()
    from backend.email_analysis import analyze_email
    try:
        result = analyze_email(request.text, request.sender, request.subject, request.links)
        return ScanResponse(**result, scan_timestamp=timestamp())
    except Exception:
        logging.exception("Email analysis failed")
        raise HTTPException(status_code=503, detail="Email analysis is temporarily unavailable.") from None


@app.post("/scan/sms", response_model=ScanResponse)
def scan_sms(request: SMSScanRequest):
    return text_result(request.text, "sms", request.include_explanation)


@app.post("/scan/review", response_model=ScanResponse)
def scan_review(request: ReviewScanRequest):
    return text_result(request.text, "review")


def url_result(value):
    try:
        validate_url(value)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from None
    if is_globally_safe(value):
        return ScanResponse(
            input_type="url", label="legitimate", confidence=0,
            risk_level="LOW", risk_score=0,
            reasons=["This site is on the shared safe list."],
            scan_timestamp=timestamp(),
        )
    require_models()
    try:
        result = predict_url(value)
        label, confidence = result["label"], result["confidence"]
        reasons = list(result.get("suspicious_features", []))
        trusted = _extract_root_domain(value) in TRUSTED_DOMAINS
        heuristic_score = 0
        if not trusted:
            features = extract_url_features(value)
            reasons.extend(flag for flag in features.get("suspicious_flags", []) if flag not in reasons)
            heuristic_score = compute_url_risk_score(features)
        level, score = determine_risk(label, confidence)
        if heuristic_score > score:
            score, label = heuristic_score, "phishing"
            level = "CRITICAL" if score >= 85 else "HIGH" if score >= 70 else "MEDIUM" if score >= 50 else "LOW"
        if label == "phishing" and not reasons:
            reasons.append("This link looks suspicious. Check the address before opening it.")
        return ScanResponse(
            input_type="url", label=label, confidence=confidence,
            risk_level=level, risk_score=score, reasons=reasons, scan_timestamp=timestamp(),
        )
    except HTTPException:
        raise
    except Exception:
        logging.exception("URL analysis failed")
        raise HTTPException(status_code=503, detail="Analysis is temporarily unavailable.") from None


@app.post("/scan/url", response_model=ScanResponse)
def scan_url(request: URLScanRequest):
    return url_result(request.url)


@app.post("/scan/url/chain", response_model=URLChainResponse)
def scan_url_chain(request: URLScanRequest):
    original = url_result(request.url)
    try:
        chain = follow_redirects(request.url)
        complete = True
    except Exception:
        chain, complete = [request.url], False
    results = [original] + [url_result(value) for value in chain[1:]]
    worst = max(results, key=lambda item: item.risk_score)
    final = results[-1]
    reasons = list(worst.reasons)
    if not complete:
        reasons.append("Redirect checks could not finish. This result covers only the submitted URL.")
    return URLChainResponse(
        redirect_count=len(chain) - 1, redirect_chain=chain, final_url=chain[-1],
        final_url_safe=complete and final.label == "legitimate" and final.risk_level == "LOW",
        input_type="url", label=worst.label, confidence=worst.confidence,
        risk_level=worst.risk_level, risk_score=worst.risk_score,
        reasons=reasons, scan_timestamp=timestamp(),
    )


@app.post("/feedback", response_model=FeedbackResponse)
def handle_feedback(request: FeedbackRequest):
    record = {
        "id": request.id or str(uuid4()), "input": request.input,
        "correct_label": request.correct_label, "input_type": request.input_type,
        "timestamp": timestamp(),
    }
    try:
        if request.correct_label in {"legitimate", "genuine"}:
            record_safe_feedback(request.input, request.input_type, request.id)
            if not turso_configured():
                return JSONResponse(status_code=202, content={"status": "queued_local", "message": "Feedback saved to temporary local storage; configure Turso for durable storage."})
        else:
            from backend.feedback_store import save_feedback
            storage = save_feedback(record)
            if storage != "external":
                return JSONResponse(status_code=202, content={"status": "queued_local", "message": "Feedback accepted in temporary storage; durable storage is not configured yet."})
        return FeedbackResponse(status="received", message="Feedback saved.")
    except Exception:
        logging.exception("Feedback could not be stored")
        raise HTTPException(status_code=503, detail="Feedback storage is temporarily unavailable.") from None
