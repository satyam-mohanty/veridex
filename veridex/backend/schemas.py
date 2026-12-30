from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any, Literal


class EmailScanRequest(BaseModel):
    sender: str = Field(default="", max_length=320)
    subject: str = Field(default="", max_length=1000)
    links: List[str] = Field(default_factory=list, max_length=20)
    include_explanation: bool = True
    text: str = Field(..., min_length=3, max_length=20000, description="The email content to scan")


class SMSScanRequest(BaseModel):
    include_explanation: bool = True
    text: str = Field(..., min_length=3, max_length=20000, description="The SMS content to scan")


class URLScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096, description="The URL to scan")


class ReviewScanRequest(BaseModel):
    text: str = Field(..., min_length=5, max_length=20000, description="The e-commerce review content to scan")


class ScanResponse(BaseModel):
    category: Optional[str] = None
    category_confidence: Optional[float] = None
    sender_domain: Optional[str] = None
    sender_recognized: bool = False
    sender_authenticated: bool = False
    input_type: str
    label: str
    confidence: float
    risk_level: str
    risk_score: int
    reasons: List[str]
    top_keywords: Optional[List[str]] = Field(default_factory=list)
    explanation: Optional[List[Dict[str, Any]]] = None
    scan_timestamp: str


class URLChainResponse(BaseModel):
    redirect_count: int
    redirect_chain: List[str]
    final_url: str
    final_url_safe: bool
    input_type: str
    label: str
    confidence: float
    risk_level: str
    risk_score: int
    reasons: List[str]
    scan_timestamp: str


class HealthResponse(BaseModel):
    status: str
    models_loaded: bool
    db_connected: bool = False


class FeedbackRequest(BaseModel):
    id: Optional[str] = Field(default=None, max_length=64)
    input: str = Field(..., min_length=3, max_length=20000)
    correct_label: Literal["legitimate", "phishing", "genuine", "fake"]
    input_type: Literal["url", "email", "sms", "review"]


class FeedbackResponse(BaseModel):
    status: str
    message: str
