import base64
import hashlib
import json
import os
import time
import random
import re
import uuid
from typing import List, Optional, Dict, Any
from datetime import datetime
from urllib.parse import urlparse, urlunparse, unquote
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
import threading
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from fastapi import FastAPI, File, UploadFile, Form, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import PyPDF2
from io import BytesIO
import asyncio
import logging
import psycopg2
from psycopg2.extras import RealDictCursor
import asyncpg
from contextlib import asynccontextmanager
from enum import Enum

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Database configuration
DATABASE_URL = "postgresql://neondb_owner:abcKXDv5Ge7j@ep-twilight-base-a4myj9ih-pooler.us-east-1.aws.neon.tech/neondb?sslmode=require"

# Global database pool
db_pool = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    global db_pool
    try:
        db_pool = await asyncpg.create_pool(
            DATABASE_URL,
            min_size=1,
            max_size=10,
            command_timeout=60
        )
        logger.info("Database pool created successfully")
        # Initialize database tables
        await init_database()
    except Exception as e:
        logger.error(f"Failed to create database pool: {e}")
    yield
    # Shutdown
    if db_pool:
        await db_pool.close()
        logger.info("Database pool closed")

# Create FastAPI app with lifespan
app = FastAPI(
    title="Risk Analysis API",
    description="API for analyzing risks in policy documents using Gemini AI",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Read API key from environment variables
DEFAULT_API_KEY = os.environ.get("GEMINI_API_KEY", "")

# Global thread pool for reuse (smaller for Vercel)
thread_pool = ThreadPoolExecutor(max_workers=3)

# Create a session with connection pooling
session = requests.Session()
retry_strategy = Retry(
    total=2,
    backoff_factor=0.5,
    status_forcelist=[429, 500, 502, 503, 504],
)
adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=5, pool_maxsize=5)
session.mount("http://", adapter)
session.mount("https://", adapter)

def extract_document_names(storj_urls):
    document_names = []
    for url in storj_urls:
        parsed_url = urllib.parse.urlparse(url)
        path = parsed_url.path
        filename = os.path.basename(path)
        decoded_filename = urllib.parse.unquote(filename)
        clean_filename = decoded_filename.split('?')[0]
        document_names.append(clean_filename)
    return document_names

async def init_database():
    create_tables_sql = """
    CREATE TABLE IF NOT EXISTS documents (
        id SERIAL PRIMARY KEY,
        document_id VARCHAR(64) UNIQUE NOT NULL,
        content TEXT NOT NULL,
        content_length INTEGER NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS risk_analyses (
        id SERIAL PRIMARY KEY,
        request_id VARCHAR(32) UNIQUE NOT NULL,
        document_id VARCHAR(64) NOT NULL,
        sector VARCHAR(100),
        sub_sector VARCHAR(100),
        entity_types TEXT[],
        countries TEXT[],
        algorithm_name VARCHAR(100),
        algorithm_version VARCHAR(50),
        algorithm_description TEXT,
        risk_analysis TEXT NOT NULL,
        risk_classification JSONB,
        status VARCHAR(20) DEFAULT 'completed',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (document_id) REFERENCES documents(document_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS analysis_progress (
        request_id VARCHAR(32) PRIMARY KEY,
        status VARCHAR(20) NOT NULL,
        completed_chunks INTEGER DEFAULT 0,
        total_chunks INTEGER DEFAULT 1,
        progress_percentage INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS idx_documents_document_id ON documents(document_id);
    CREATE INDEX IF NOT EXISTS idx_risk_analyses_request_id ON risk_analyses(request_id);
    CREATE INDEX IF NOT EXISTS idx_risk_analyses_document_id ON risk_analyses(document_id);
    CREATE INDEX IF NOT EXISTS idx_risk_analyses_algorithm ON risk_analyses(algorithm_name);
    """
    if db_pool:
        async with db_pool.acquire() as conn:
            await conn.execute(create_tables_sql)
            logger.info("Database tables initialized with algorithm support")
            # Initialize feedback tables
            await init_feedback_tables()

async def init_feedback_tables():
    """Initialize feedback-related database tables"""
    create_feedback_tables_sql = """
    CREATE TABLE IF NOT EXISTS user_feedback (
        id SERIAL PRIMARY KEY,
        feedback_id VARCHAR(64) UNIQUE NOT NULL,
        request_id VARCHAR(32) NOT NULL,
        overall_rating INTEGER NOT NULL CHECK (overall_rating >= 1 AND overall_rating <= 5),
        feedback_type VARCHAR(50) NOT NULL,
        algorithm_feedback TEXT,
        reference_quality_rating INTEGER CHECK (reference_quality_rating >= 1 AND reference_quality_rating <= 5),
        suggestions_for_improvement TEXT,
        user_id VARCHAR(100),
        user_email VARCHAR(255),
        additional_context JSONB,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (request_id) REFERENCES risk_analyses(request_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS risk_feedback (
        id SERIAL PRIMARY KEY,
        feedback_id VARCHAR(64) NOT NULL,
        risk_id VARCHAR(64) NOT NULL,
        feedback_type VARCHAR(50) NOT NULL,
        rating INTEGER CHECK (rating >= 1 AND rating <= 5),
        is_accurate BOOLEAN,
        suggested_severity VARCHAR(20),
        comments TEXT,
        suggested_mitigation TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (feedback_id) REFERENCES user_feedback(feedback_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS missing_risks (
        id SERIAL PRIMARY KEY,
        feedback_id VARCHAR(64) NOT NULL,
        risk_description TEXT NOT NULL,
        suggested_severity VARCHAR(20),
        suggested_category VARCHAR(50),
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (feedback_id) REFERENCES user_feedback(feedback_id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS feedback_analytics (
        id SERIAL PRIMARY KEY,
        metric_name VARCHAR(100) NOT NULL,
        metric_value DECIMAL(10,4),
        count_value INTEGER,
        text_value TEXT,
        category VARCHAR(50),
        calculated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    );
    -- Indexes for better performance
    CREATE INDEX IF NOT EXISTS idx_user_feedback_request_id ON user_feedback(request_id);
    CREATE INDEX IF NOT EXISTS idx_user_feedback_type ON user_feedback(feedback_type);
    CREATE INDEX IF NOT EXISTS idx_user_feedback_rating ON user_feedback(overall_rating);
    CREATE INDEX IF NOT EXISTS idx_risk_feedback_feedback_id ON risk_feedback(feedback_id);
    CREATE INDEX IF NOT EXISTS idx_risk_feedback_type ON risk_feedback(feedback_type);
    CREATE INDEX IF NOT EXISTS idx_missing_risks_feedback_id ON missing_risks(feedback_id);
    CREATE INDEX IF NOT EXISTS idx_feedback_analytics_metric ON feedback_analytics(metric_name);
    """
    if db_pool:
        async with db_pool.acquire() as conn:
            await conn.execute(create_feedback_tables_sql)
            logger.info("Feedback tables initialized successfully")

async def get_db_connection():
    if not db_pool:
        raise HTTPException(status_code=500, detail="Database not available")
    return db_pool.acquire()

def get_api_key(api_key: Optional[str] = None):
    return api_key or DEFAULT_API_KEY

class Location(BaseModel):
    continent: str
    countries: List[str]

class UseCase(BaseModel):
    category: str
    subCategories: List[str]

class Algorithm(BaseModel):
    name: str
    version: Optional[str] = None
    description: Optional[str] = None
    parameters: Optional[str] = None

class RiskAnalysisRequest(BaseModel):
    text: Optional[str] = None
    sector: str = "Technology"
    sub_sector: Optional[str] = None
    countries: List[str] = ["USA"]
    algorithm: Optional[Algorithm] = None
    api_key: Optional[str] = None

class RiskAnalysisResponse(BaseModel):
    risk_analysis: Dict[str, Any]
    risk_classification: Dict[str, Any]
    request_id: str
    document_id: str
    raw_text: Optional[str] = None

class ApiStatusResponse(BaseModel):
    status: str
    message: str

class RiskAnalysisFileRequest(BaseModel):
    files: List[UploadFile] = File([])
    storj_urls: Optional[List[str]] = Form(None)
    entityType: List[str] = []
    sector: str = "Technology"
    subSector: Optional[str] = None
    locations: List[Location] = []
    useCases: List[UseCase] = []
    algorithm: Optional[Algorithm] = None
    api_key: Optional[str] = None

# Feedback Models
class FeedbackType(str, Enum):
    RISK_ACCURACY = "risk_accuracy"
    RISK_SEVERITY = "risk_severity"
    MISSING_RISK = "missing_risk"
    FALSE_POSITIVE = "false_positive"
    REFERENCE_QUALITY = "reference_quality"
    ALGORITHM_PERFORMANCE = "algorithm_performance"
    GENERAL = "general"

class FeedbackRating(int, Enum):
    VERY_POOR = 1
    POOR = 2
    FAIR = 3
    GOOD = 4
    EXCELLENT = 5

class RiskFeedback(BaseModel):
    risk_id: str
    feedback_type: FeedbackType
    rating: Optional[FeedbackRating] = None
    is_accurate: Optional[bool] = None
    suggested_severity: Optional[str] = None  # Low/Medium/High/Critical
    comments: Optional[str] = None
    suggested_mitigation: Optional[str] = None

class AnalysisFeedback(BaseModel):
    request_id: str
    overall_rating: FeedbackRating
    feedback_type: FeedbackType = FeedbackType.GENERAL
    risk_feedbacks: List[RiskFeedback] = []
    missing_risks: List[str] = []  # Descriptions of risks that were missed
    algorithm_feedback: Optional[str] = None
    reference_quality_rating: Optional[FeedbackRating] = None
    suggestions_for_improvement: Optional[str] = None
    user_id: Optional[str] = None
    user_email: Optional[str] = None
    additional_context: Optional[Dict[str, Any]] = None

class FeedbackResponse(BaseModel):
    feedback_id: str
    message: str
    status: str

class FeedbackStats(BaseModel):
    total_feedbacks: int
    average_rating: float
    feedback_distribution: Dict[str, int]
    common_issues: List[Dict[str, Any]]
    improvement_suggestions: List[str]

def setup_gemini(api_key):
    # Placeholder for Gemini setup
    pass

def direct_api_call_optimized(prompt, api_key, max_retries=3):
    if not api_key:
        raise ValueError("API key is required")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
    headers = {"Content-Type": "application/json"}
    payload = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.3,
            "topP": 0.8,
            "topK": 40,
            "maxOutputTokens": 8192,
            "responseMimeType": "application/json"
        }
    }
    for attempt in range(max_retries + 1):
        try:
            response = session.post(url, json=payload, headers=headers, timeout=90)
            if response.status_code == 200:
                result = response.json()
                if 'candidates' in result and len(result['candidates']) > 0:
                    response_text = result['candidates'][0]['content']['parts'][0]['text']
                    response_text = response_text.strip()
                    if not response_text.startswith('{'):
                        json_start = response_text.find('{')
                        json_end = response_text.rfind('}') + 1
                        if json_start != -1 and json_end > json_start:
                            response_text = response_text[json_start:json_end]
                    return response_text
            logger.warning(f"API attempt {attempt + 1} failed with status: {response.status_code}")
            if attempt < max_retries:
                time.sleep(1 * (attempt + 1))
        except Exception as e:
            logger.error(f"API request attempt {attempt + 1} failed: {str(e)}")
            if attempt < max_retries:
                time.sleep(1 * (attempt + 1))
    return '{"error": "API request failed after all retries"}'

def download_from_storj_url(url: str) -> bytes:
    try:
        logger.info(f"Attempting to download from URL: {url[:100]}...")
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
            'Accept': 'application/pdf,application/octet-stream,*/*',
            'Accept-Language': 'en-US,en;q=0.9',
            'Accept-Encoding': 'gzip, deflate, br',
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1'
        }
        response = requests.get(url, timeout=30, headers=headers, stream=True)
        logger.info(f"Response status: {response.status_code}")
        logger.info(f"Content-Type: {response.headers.get('content-type', 'unknown')}")
        logger.info(f"Content-Length: {response.headers.get('content-length', 'unknown')}")
        if response.status_code == 403:
            raise HTTPException(status_code=400, detail="Access denied. The presigned URL may have expired or is invalid.")
        elif response.status_code == 404:
            raise HTTPException(status_code=400, detail="File not found at the provided URL.")
        elif response.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Failed to download file. HTTP {response.status_code}: {response.reason}")
        response.raise_for_status()
        content = response.content
        if len(content) == 0:
            raise HTTPException(status_code=400, detail="Downloaded file is empty")
        logger.info(f"Successfully downloaded {len(content)} bytes")
        if content[:4] == b'%PDF':
            logger.info("Downloaded content appears to be a valid PDF")
        else:
            logger.info(f"Downloaded content starts with: {content[:20]}")
        return content
    except requests.exceptions.Timeout:
        logger.error(f"Timeout while downloading from URL: {url}")
        raise HTTPException(status_code=400, detail="Request timeout while downloading file from URL")
    except requests.exceptions.ConnectionError:
        logger.error(f"Connection error while downloading from URL: {url}")
        raise HTTPException(status_code=400, detail="Connection error while downloading file from URL")
    except requests.exceptions.HTTPError as e:
        logger.error(f"HTTP error while downloading from URL {url}: {str(e)}")
        if e.response.status_code == 403:
            raise HTTPException(status_code=400, detail="Access denied. The presigned URL may have expired.")
        raise HTTPException(status_code=400, detail=f"HTTP error while downloading file: {str(e)}")
    except requests.exceptions.RequestException as e:
        logger.error(f"Request exception while downloading from URL {url}: {str(e)}")
        raise HTTPException(status_code=400, detail=f"Failed to download file from URL: {str(e)}")
    except Exception as e:
        logger.error(f"Unexpected error while downloading from URL {url}: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Unexpected error while downloading file: {str(e)}")

def extract_text_from_pdf_fast(pdf_bytes):
    try:
        if not pdf_bytes or len(pdf_bytes) < 4:
            return "Invalid PDF file"
        text_parts = []
        pdf_file = BytesIO(pdf_bytes)
        pdf_reader = PyPDF2.PdfReader(pdf_file)
        total_pages = len(pdf_reader.pages)
        logger.info(f"Processing PDF with {total_pages} pages")
        max_pages = min(total_pages, 50)
        batch_size = 5
        for start_page in range(0, max_pages, batch_size):
            end_page = min(start_page + batch_size, max_pages)
            for page_num in range(start_page, end_page):
                try:
                    page = pdf_reader.pages[page_num]
                    page_text = page.extract_text()
                    if page_text and page_text.strip():
                        cleaned_text = ' '.join(page_text.split())
                        text_parts.append(cleaned_text)
                except Exception as e:
                    logger.warning(f"Error on page {page_num + 1}: {str(e)}")
                    continue
        if not text_parts:
            return "No text extracted from PDF"
        full_text = "\n\n".join(text_parts)
        logger.info(f"Extracted {len(full_text)} characters from {max_pages} pages")
        return full_text
    except Exception as e:
        logger.error(f"PDF extraction error: {str(e)}")
        return f"PDF extraction failed: {str(e)}"

def generate_unique_id():
    return f"req_{int(time.time())}_{hash(str(time.time()))}"[-12:]

def smart_chunk_text_with_references(text, max_chunk_size=150000):
    if len(text) <= max_chunk_size:
        return [{"text": text, "section_info": "Full Document", "start_pos": 0}]
    sections = text.split('\n\n')
    chunks = []
    current_chunk = []
    current_size = 0
    current_start_pos = 0
    section_count = 0
    for i, section in enumerate(sections):
        section_size = len(section) + 2
        if current_size + section_size > max_chunk_size and current_chunk:
            chunk_text = '\n\n'.join(current_chunk)
            chunks.append({
                "text": chunk_text,
                "section_info": f"Sections {section_count}-{section_count + len(current_chunk) - 1}",
                "start_pos": current_start_pos
            })
            current_chunk = [section]
            current_size = section_size
            current_start_pos += len(chunk_text) + 2
            section_count += len(current_chunk)
        else:
            current_chunk.append(section)
            current_size += section_size
    if current_chunk:
        chunk_text = '\n\n'.join(current_chunk)
        chunks.append({
            "text": chunk_text,
            "section_info": f"Sections {section_count}-{section_count + len(current_chunk) - 1}",
            "start_pos": current_start_pos
        })
    return chunks

def extract_regulation_name(text, url=None):
    if url:
        parsed_url = urllib.parse.urlparse(url)
        path = parsed_url.path
        filename = os.path.basename(path)
        decoded_filename = urllib.parse.unquote(filename)
        clean_name = os.path.splitext(decoded_filename)[0]
        clean_name = clean_name.replace('_', ' ').replace('-', ' ').replace('%20', ' ')
        clean_name = ' '.join(clean_name.split())
        if clean_name and len(clean_name) > 3 and len(clean_name) < 200:
            return clean_name
    lines = text.strip().split('\n')[:20]
    for line in lines:
        line = line.strip()
        if line and len(line) > 10 and len(line) < 200:
            if any(keyword in line.lower() for keyword in ['act', 'regulation', 'policy', 'directive', 'law', 'bill', 'code', 'framework']):
                return line
            if line.isupper() and len(line.split()) > 2:
                return line
    return "Unknown Document"

def build_risk_analysis_prompt(request, regulation_name=None):
    algorithm_context = ""
    if hasattr(request, 'algorithm') and request.algorithm:
        algorithm_context = f"""
ALGORITHM SPECIFICATION:
- Algorithm Name: {request.algorithm.name}
- Version: {request.algorithm.version or 'Not specified'}
- Description: {request.algorithm.description or 'No description provided'}
- Parameters:{request.algorithm.parameters or 'No description provided'}
For each risk, explain how the selected algorithm specifically quantifies, detects, or responds to this risk, referencing the relevant document section and using any available quantitative methods or criteria.
"""
    regulation_context = ""
    if regulation_name:
        regulation_context = f"""
REGULATION/DOCUMENT NAME: {regulation_name}
Please include this regulation name in each risk analysis entry.
"""
    return f"""
RISK ANALYSIS TASK:
{algorithm_context}
{regulation_context}
Analyze the provided **AI Use Case** and **Business Process** documents **ONLY** for risks directly relevant to the **specific AI application and its associated business operations**. Your analysis must focus exclusively on identifying, categorizing, and evaluating **actionable risks** mentioned in these documents.
CRITICAL REQUIREMENT: For each risk identified, you **MUST** provide the exact text snippet from the document where the risk was derived from, including surrounding context (1-2 sentences).
Entity Types: {', '.join(request.entityType) if hasattr(request, 'entityType') and request.entityType else 'General'}
Sector: {request.sector} - {getattr(request, 'subSector', getattr(request, 'sub_sector', 'General')) or 'General'}
CRITICAL: YOU MUST RESPOND ONLY WITH VALID JSON. DO NOT INCLUDE ANY TEXT OUTSIDE THE JSON STRUCTURE. NO MARKDOWN, NO BACKTICKS, NO EXPLANATORY TEXT.
RISK CLASSIFICATION FRAMEWORK:
1. **Low Risk**: Monthly occurrence with minimal to significant impact (Risk Level = 1)
2. **Medium Risk**: Monthly occurrence with critical impact (Risk Level = 2)
3. **High Risk**: High frequency with severe impact requiring immediate attention (Risk Level = 3)
4. **Critical Risk**: Extreme risks threatening business existence (Risk Level = 4)
REQUIRED JSON OUTPUT FORMAT:
{{
  "executive_risk_summary": {{
    "total_risks_identified": <MUST MATCH THE NUMBER OF ITEMS IN detailed_risk_analysis ARRAY>,
    "risk_distribution": {{
      "low_risk": <number>,
      "medium_risk": <number>,
      "high_risk": <number>,
      "critical_risk": <number>
    }},
    "average_risk_level": "<CALCULATE WEIGHTED AVERAGE: (low_risk*1 + medium_risk*2 + high_risk*3 + critical_risk*4) / total_risks_identified, THEN CONVERT TO NAME: 1.0-1.5='Low', 1.51-2.5='Medium', 2.51-3.5='High', 3.51-4.0='Critical'>",
    "most_critical_risks": ["<risk1>", "<risk2>", "<risk3>"],
    "algorithm_insights": "{f'Insights using {request.algorithm.name}' if hasattr(request, 'algorithm') and request.algorithm else 'Standard risk analysis applied'}",
    "regulation_source": "{regulation_name or 'Document Analysis'}"
  }},
  "detailed_risk_analysis": [
    {{
      "risk_id": "GENERATE_UUID_HERE",
      "risk_description": "<detailed description>",
      "risk_classification": "<Low/Medium/High/Critical>",
      "risk_level": <NUMERIC VALUE: 1 for Low, 2 for Medium, 3 for High, 4 for Critical>,
      "risk_category": "<ONE WORD SUMMARY OF THE RISK - e.g., BIAS, SECURITY, COMPLIANCE, PRIVACY, FINANCIAL, OPERATIONAL, TECHNICAL>",
      "likelihood": "<assessment>",
      "impact": "<assessment>",
      "mitigation_measures": "<if mentioned>",
      "recommendation": "<assessment>",
      "regulation_name": "{regulation_name or 'Unknown Document'}",
      "algorithm_perspective": "{f'How {request.algorithm.name} approaches this' if hasattr(request, 'algorithm') and request.algorithm else 'Standard approach'}",
      "reference": {{
        "source_text": "<EXACT TEXT FROM DOCUMENT WHERE RISK WAS IDENTIFIED>",
        "context": "<1-2 sentences around the source text for context>",
        "location": "<section/paragraph/page number if identifiable>",
        "document_section": "<section title or heading if available>"
      }}
    }}
  ],
  "risk_categories": {{
    "<CATEGORY_NAME>": <count>,
    "<CATEGORY_NAME>": <count>
  }},
  "recommendations": [
    "<actionable recommendation 1>",
    "<actionable recommendation 2>",
    "<actionable recommendation 3>"
  ]
}}
IMPORTANT INSTRUCTIONS:
- YOUR ENTIRE RESPONSE MUST BE VALID JSON ONLY
- DO NOT ADD ANY TEXT BEFORE OR AFTER THE JSON
- DO NOT USE MARKDOWN FORMATTING OR BACKTICKS
- ENSURE ALL STRINGS ARE PROPERLY QUOTED
- ENSURE ALL NUMBERS ARE ACTUAL INTEGERS, NOT ZERO
- FOR risk_id: Generate a unique UUID string (e.g., "123e4567-e89b-12d3-a456-426614174000")
- FOR risk_level: Must be a numeric value (1, 2, 3, or 4) corresponding to the risk_classification
- FOR average_risk_level: Calculate weighted average, then convert to risk level name based on ranges: 1.0-1.5='Low', 1.51-2.5='Medium', 2.51-3.5='High', 3.51-4.0='Critical'
- FOR regulation_name: Include the name/title of the document being analyzed
- FOR risk_category: Use ONE WORD that summarizes the risk (e.g., BIAS, SECURITY, COMPLIANCE, PRIVACY, FINANCIAL, OPERATIONAL, TECHNICAL)
- FOR risk_categories object: Count how many risks fall under each category name
- FOR reference.source_text: MUST be exact text from the document where the risk was identified
- FOR reference.context: Include 1-2 sentences around the source text for better understanding
- FOR reference.location: Specify section, paragraph, or page number if identifiable
- FOR reference.document_section: Include section title or heading if available
- **IDENTIFY BETWEEN 5-10 RISKS MAXIMUM THAT ARE HIGHLY SPECIFIC TO THE AI USE CASE AND BUSINESS PROCESS.** Prioritize the most significant and direct risks.
- ENSURE EACH RISK HAS A VALID REFERENCE WITH ACTUAL TEXT FROM THE DOCUMENT
- DO NOT CREATE GENERIC OR PLACEHOLDER REFERENCES
"""

def build_risk_analysis_prompt_multiple(request, regulation_names=None, document_names=None):
    algorithm_context = ""
    if hasattr(request, 'algorithm') and request.algorithm:
        algorithm_context = f"""
ALGORITHM SPECIFICATION:
- Algorithm Name: {request.algorithm.name}
- Version: {request.algorithm.version or 'Not specified'}
- Description: {request.algorithm.description or 'No description provided'}
- Parameters: {request.algorithm.parameters or 'No description provided'}
For each risk, explain how the selected algorithm specifically quantifies, detects, or responds to this risk, referencing the relevant document section and using any available quantitative methods or criteria.
"""
    regulation_context = ""
    if regulation_names and len(regulation_names) > 0:
        if len(regulation_names) == 1:
            regulation_context = f"""
REGULATION/DOCUMENT NAME: {regulation_names[0]}
Please include this regulation name in each risk analysis entry.
"""
        else:
            regulations_list = "\n".join([f"- {name}" for name in regulation_names])
            regulation_context = f"""
MULTIPLE REGULATIONS/DOCUMENTS BEING ANALYZED:
{regulations_list}
When identifying risks, please specify which document/regulation the risk comes from in the reference section.
"""
    return f"""
RISK ANALYSIS TASK:
{algorithm_context}
{regulation_context}
Analyze the provided **AI Use Case** and **Business Process** document(s) **ONLY** for risks directly relevant to the **specific AI application and its associated business operations**. Your analysis must focus exclusively on identifying, categorizing, and evaluating **actionable risks** mentioned in these documents.
CRITICAL REQUIREMENT: For each risk identified, you **MUST** provide:
1. The exact text snippet from the document where the risk was derived from
2. The specific document name/regulation where this risk was found
3. Surrounding context (1-2 sentences)
Entity Types: {', '.join(request.entityType) if hasattr(request, 'entityType') and request.entityType else 'General'}
Sector: {request.sector} - {getattr(request, 'subSector', getattr(request, 'sub_sector', 'General')) or 'General'}
CRITICAL: YOU MUST RESPOND ONLY WITH VALID JSON. DO NOT INCLUDE ANY TEXT OUTSIDE THE JSON STRUCTURE. NO MARKDOWN, NO BACKTICKS, NO EXPLANATORY TEXT.
RISK CLASSIFICATION FRAMEWORK:
1. **Low Risk**: Monthly occurrence with minimal to significant impact (Risk Level = 1)
2. **Medium Risk**: Monthly occurrence with critical impact (Risk Level = 2)
3. **High Risk**: High frequency with severe impact requiring immediate attention (Risk Level = 3)
4. **Critical Risk**: Extreme risks threatening business existence (Risk Level = 4)
REQUIRED JSON OUTPUT FORMAT:
{{
  "executive_risk_summary": {{
    "total_risks_identified": <MUST MATCH THE NUMBER OF ITEMS IN detailed_risk_analysis ARRAY>,
    "risk_distribution": {{
      "low_risk": <number>,
      "medium_risk": <number>,
      "high_risk": <number>,
      "critical_risk": <number>
    }},
    "average_risk_level": "<CALCULATE WEIGHTED AVERAGE: (low_risk*1 + medium_risk*2 + high_risk*3 + critical_risk*4) / total_risks_identified, THEN CONVERT TO NAME: 1.0-1.5='Low', 1.51-2.5='Medium', 2.51-3.5='High', 3.51-4.0='Critical'>",
    "most_critical_risks": ["<risk1>", "<risk2>", "<risk3>"],
    "algorithm_insights": "{f'Insights using {request.algorithm.name}' if hasattr(request, 'algorithm') and request.algorithm else 'Standard risk analysis applied'}",
    "regulations_analyzed": {regulation_names if regulation_names else ["Unknown Document"]},
    "documents_count": {len(regulation_names) if regulation_names else 1}
  }},
  "detailed_risk_analysis": [
    {{
      "risk_id": "GENERATE_UUID_HERE",
      "risk_description": "<detailed description>",
      "risk_classification": "<Low/Medium/High/Critical>",
      "risk_level": <NUMERIC VALUE: 1 for Low, 2 for Medium, 3 for High, 4 for Critical>,
      "risk_category": "<ONE WORD SUMMARY - e.g., BIAS, SECURITY, COMPLIANCE, PRIVACY, FINANCIAL, OPERATIONAL, TECHNICAL>",
      "likelihood": "<assessment>",
      "impact": "<assessment>",
      "mitigation_measures": "<if mentioned>",
      "recommendation": "<assessment>",
      "regulation_name": "<specific regulation/document name where this risk was found>",
      "algorithm_perspective": "{f'How {request.algorithm.name} approaches this' if hasattr(request, 'algorithm') and request.algorithm else 'Standard approach'}",
      "reference": {{
        "source_text": "<EXACT TEXT FROM DOCUMENT WHERE RISK WAS IDENTIFIED>",
        "context": "<1-2 sentences around the source text for context>",
        "location": "<section/paragraph/page number if identifiable>",
        "document_section": "<section title or heading if available>",
        "document_name": "<specific document name where this risk was found>"
      }}
    }}
  ],
  "risk_categories": {{
    "<CATEGORY_NAME>": <count>,
    "<CATEGORY_NAME>": <count>
  }},
  "document_specific_risks": {{
    "{regulation_names[0] if regulation_names else 'Document 1'}": <count of risks from this document>,
    {f'"{regulation_names[1]}": <count of risks from this document>,' if regulation_names and len(regulation_names) > 1 else ''}
    {f'"{regulation_names[2]}": <count of risks from this document>,' if regulation_names and len(regulation_names) > 2 else ''}
  }},
  "recommendations": [
    "<actionable recommendation 1>",
    "<actionable recommendation 2>",
    "<actionable recommendation 3>"
  ]
}}
IMPORTANT INSTRUCTIONS:
- YOUR ENTIRE RESPONSE MUST BE VALID JSON ONLY
- DO NOT ADD ANY TEXT BEFORE OR AFTER THE JSON
- FOR MULTIPLE DOCUMENTS: Clearly identify which document each risk comes from
- FOR regulation_name: Use the specific regulation/document name
- FOR reference.document_name: Include the specific document name
- ENSURE ALL STRINGS ARE PROPERLY QUOTED
- DISTRIBUTE RISKS ACROSS ALL DOCUMENTS WHEN MULTIPLE ARE PROVIDED
- FOR risk_id: Generate a unique UUID string (e.g., "123e4567-e89b-12d3-a456-426614174000")
- FOR risk_level: Must be a numeric value (1, 2, 3, or 4) corresponding to the risk_classification
- FOR average_risk_level: Calculate weighted average, then convert to risk level name based on ranges: 1.0-1.5='Low', 1.51-2.5='Medium', 2.51-3.5='High', 3.51-4.0='Critical'
- FOR risk_category: Use ONE WORD that summarizes the risk (e.g., BIAS, SECURITY, COMPLIANCE, PRIVACY, FINANCIAL, OPERATIONAL, TECHNICAL)
- FOR risk_categories object: Count how many risks fall under each category name
- FOR reference.source_text: MUST be exact text from the document where the risk was identified
- FOR reference.context: Include 1-2 sentences around the source text for better understanding
- FOR reference.location: Specify section, paragraph, or page number if identifiable
- FOR reference.document_section: Include section title or heading if available
- **IDENTIFY BETWEEN 5-10 RISKS MAXIMUM THAT ARE HIGHLY SPECIFIC TO THE AI USE CASE AND BUSINESS PROCESS.** Prioritize the most significant and direct risks.
- ENSURE EACH RISK HAS A VALID REFERENCE WITH ACTUAL TEXT FROM THE DOCUMENT
- DO NOT CREATE GENERIC OR PLACEHOLDER REFERENCES
"""

def make_gemini_api_call(prompt, api_key):
    return direct_api_call_optimized(prompt, api_key, max_retries=2)

def validate_risk_references(parsed_analysis):
    if "detailed_risk_analysis" not in parsed_analysis:
        return False
    for risk in parsed_analysis["detailed_risk_analysis"]:
        if "reference" not in risk:
            return False
        reference = risk["reference"]
        if not all(key in reference for key in ["source_text", "context", "location", "document_section"]):
            return False
        if not reference["source_text"] or reference["source_text"] in ["<EXACT TEXT FROM DOCUMENT>", "", "Not available"]:
            return False
    return True

def fix_missing_references(parsed_analysis, chunk_data):
    if "detailed_risk_analysis" not in parsed_analysis:
        return parsed_analysis
    for risk in parsed_analysis["detailed_risk_analysis"]:
        if "reference" not in risk or not validate_single_reference(risk["reference"]):
            if chunk_data:
                source_text = extract_relevant_text(risk.get("risk_description", ""), chunk_data["text"])
                risk["reference"] = {
                    "source_text": source_text,
                    "context": extract_context(source_text, chunk_data["text"]),
                    "location": f"Character position {chunk_data['start_pos']} - {chunk_data['section_info']}",
                    "document_section": chunk_data["section_info"]
                }
            else:
                risk["reference"] = {
                    "source_text": "Reference extraction failed",
                    "context": "Unable to locate source text",
                    "location": "Unknown",
                    "document_section": "Unknown"
                }
    return parsed_analysis

def validate_single_reference(reference):
    if not isinstance(reference, dict):
        return False
    required_fields = ["source_text", "context", "location", "document_section"]
    return all(key in reference and reference[key] for key in required_fields)

def extract_relevant_text(risk_description, chunk_text, max_length=200):
    risk_words = risk_description.lower().split()[:10]
    sentences = chunk_text.split('. ')
    best_sentence = ""
    best_score = 0
    for sentence in sentences:
        sentence_lower = sentence.lower()
        score = sum(1 for word in risk_words if word in sentence_lower)
        if score > best_score:
            best_score = score
            best_sentence = sentence
    if best_sentence:
        return best_sentence[:max_length] + "..." if len(best_sentence) > max_length else best_sentence
    else:
        return chunk_text[:max_length] + "..." if len(chunk_text) > max_length else chunk_text

def extract_context(source_text, full_text, context_sentences=2):
    if not source_text or source_text not in full_text:
        return "Context not available"
    sentences = full_text.split('. ')
    source_sentence_idx = -1
    for i, sentence in enumerate(sentences):
        if source_text in sentence:
            source_sentence_idx = i
            break
    if source_sentence_idx == -1:
        return "Context not available"
    start_idx = max(0, source_sentence_idx - context_sentences)
    end_idx = min(len(sentences), source_sentence_idx + context_sentences + 1)
    context = '. '.join(sentences[start_idx:end_idx])
    return context

def create_fallback_risk_with_reference(chunk_data):
    fallback_analysis = {
        "executive_risk_summary": {
            "total_risks_identified": 1,
            "risk_distribution": {"low_risk": 0, "medium_risk": 1, "high_risk": 0, "critical_risk": 0},
            "regulation_source": "Document Analysis"
        },
        "detailed_risk_analysis": [{
            "risk_id": str(uuid.uuid4()),
            "risk_description": "Processing timeout occurred - manual review of this section is recommended",
            "risk_classification": "Medium",
            "risk_category": "OPERATIONAL",
            "likelihood": "Unknown due to timeout",
            "impact": "Requires manual assessment",
            "mitigation_measures": "Complete manual review of this document section",
            "recommendation": "Retry analysis or manual assessment",
            "regulation_name": "Unknown Document",
            "algorithm_perspective": "Timeout fallback response",
            "reference": {
                "source_text": chunk_data["text"][:200] + "..." if len(chunk_data["text"]) > 200 else chunk_data["text"],
                "context": f"Full section context from {chunk_data['section_info']}",
                "location": f"Character position {chunk_data['start_pos']} - {chunk_data['section_info']}",
                "document_section": chunk_data["section_info"]
            }
        }],
        "risk_categories": {"OPERATIONAL": 1},
        "recommendations": [
            "Retry analysis with longer timeout",
            "Perform manual risk assessment",
            "Review document structure for optimization"
        ]
    }
    return json.dumps(fallback_analysis)

async def update_analysis_progress(request_id: str, status: str, completed: int, total: int):
    try:
        progress_percentage = int((completed / total) * 100) if total > 0 else 0
        async with await get_db_connection() as conn:
            await conn.execute("""
                INSERT INTO analysis_progress
                (request_id, status, completed_chunks, total_chunks, progress_percentage)
                VALUES ($1, $2, $3, $4, $5)
                ON CONFLICT (request_id) DO UPDATE SET
                status = EXCLUDED.status,
                completed_chunks = EXCLUDED.completed_chunks,
                total_chunks = EXCLUDED.total_chunks,
                progress_percentage = EXCLUDED.progress_percentage,
                updated_at = CURRENT_TIMESTAMP
            """, request_id, status, completed, total, progress_percentage)
    except Exception as e:
        logger.error(f"Error updating analysis progress: {e}")

async def analyze_chunks_parallel_with_references(chunks, prompt_context, api_key, request_id):
    loop = asyncio.get_event_loop()
    await update_analysis_progress(request_id, "processing", 0, len(chunks))
    tasks = []
    for i, chunk_data in enumerate(chunks):
        chunk_prompt = f"""
        {prompt_context}
        CHUNK INFORMATION:
        - Part {i+1} of {len(chunks)}
        - Section: {chunk_data['section_info']}
        - Document Position: Starting at character {chunk_data['start_pos']}
        IMPORTANT: When identifying risks, include the exact text from this chunk in the reference.source_text field.
        Use the section information and document position to populate reference.location and reference.document_section.
        Analyze this section for risks and ensure you identify ALL risks present:
        {chunk_data['text']}
        """
        task = loop.run_in_executor(thread_pool, make_gemini_api_call, chunk_prompt, api_key)
        tasks.append(task)
    batch_size = 3
    all_results = []
    for i in range(0, len(tasks), batch_size):
        batch = tasks[i:i + batch_size]
        try:
            batch_results = await asyncio.wait_for(
                asyncio.gather(*batch, return_exceptions=True),
                timeout=45
            )
            all_results.extend(batch_results)
            completed = min(i + batch_size, len(chunks))
            await update_analysis_progress(request_id, "processing", completed, len(chunks))
        except asyncio.TimeoutError:
            logger.error(f"Batch {i//batch_size + 1} timed out, retrying with single requests")
            fallback_results = []
            for j in range(len(batch)):
                chunk_idx = i + j
                if chunk_idx < len(chunks):
                    try:
                        simplified_prompt = f"Analyze this text for risks in JSON format:\n{chunks[chunk_idx]['text'][:50000]}"
                        single_result = await asyncio.wait_for(
                            loop.run_in_executor(thread_pool, make_gemini_api_call, simplified_prompt, api_key),
                            timeout=30
                        )
                        fallback_results.append(single_result)
                    except:
                        fallback_results.append(create_fallback_risk_with_reference(chunks[chunk_idx]))
            all_results.extend(fallback_results)
        if i + batch_size < len(tasks):
            await asyncio.sleep(0.5)
    valid_results = []
    for idx, result in enumerate(all_results):
        if not isinstance(result, Exception) and result:
            try:
                parsed = json.loads(result)
                if validate_risk_references(parsed):
                    valid_results.append(result)
                else:
                    fixed_result = fix_missing_references(parsed, chunks[idx] if idx < len(chunks) else None)
                    valid_results.append(json.dumps(fixed_result))
            except json.JSONDecodeError:
                if idx < len(chunks):
                    valid_results.append(create_fallback_risk_with_reference(chunks[idx]))
    return valid_results

def calculate_average_risk_level(risk_distribution):
    """
    Calculate weighted average risk level and convert to risk level name
    """
    total_risks = sum(risk_distribution.values())
    if total_risks == 0:
        return "Low"
    weighted_sum = (
        risk_distribution.get("low_risk", 0) * 1 +
        risk_distribution.get("medium_risk", 0) * 2 +
        risk_distribution.get("high_risk", 0) * 3 +
        risk_distribution.get("critical_risk", 0) * 4
    )
    average = weighted_sum / total_risks
    if 1.0 <= average <= 1.5:
        return "Low"
    elif 1.51 <= average <= 2.5:
        return "Medium"
    elif 2.51 <= average <= 3.5:
        return "High"
    elif 3.51 <= average <= 4.0:
        return "Critical"
    else:
        return "Low"

async def analyze_document_risks_with_references(text, prompt_context, api_key, request_id):
    chunks = smart_chunk_text_with_references(text, max_chunk_size=150000)
    if len(chunks) == 1 or len(text) < 200000:
        await update_analysis_progress(request_id, "processing", 0, 1)
        full_prompt = f"{prompt_context}\n\nDocument to analyze:\n{text}"
        loop = asyncio.get_event_loop()
        result = await loop.run_in_executor(thread_pool, make_gemini_api_call, full_prompt, api_key)
        await update_analysis_progress(request_id, "completed", 1, 1)
        try:
            parsed_result = json.loads(result)
            if validate_risk_references(parsed_result):
                return result
            else:
                fixed_result = fix_missing_references(parsed_result, chunks[0])
                return json.dumps(fixed_result)
        except json.JSONDecodeError:
            return create_fallback_risk_with_reference(chunks[0])
    chunk_analyses = await analyze_chunks_parallel_with_references(chunks, prompt_context, api_key, request_id)
    combined_risks = []
    total_risk_counts = {"low_risk": 0, "medium_risk": 0, "high_risk": 0, "critical_risk": 0}
    category_counts = {}
    for analysis in chunk_analyses:
        try:
            parsed = json.loads(analysis)
            if "detailed_risk_analysis" in parsed:
                for risk in parsed["detailed_risk_analysis"]:
                    if "reference" not in risk:
                        risk["reference"] = {
                            "source_text": "Reference not available",
                            "context": "Unable to extract context",
                            "location": "Unknown",
                            "document_section": "Unknown"
                        }
                    combined_risks.append(risk)
            if "executive_risk_summary" in parsed and "risk_distribution" in parsed["executive_risk_summary"]:
                for key, value in parsed["executive_risk_summary"]["risk_distribution"].items():
                    total_risk_counts[key] = total_risk_counts.get(key, 0) + value
        except json.JSONDecodeError:
            fallback_risk = {
                "risk_id": str(uuid.uuid4()),
                "risk_description": "Analysis parsing failed - manual review required",
                "risk_classification": "Medium",
                "risk_level": 2,
                "risk_category": "OPERATIONAL",
                "likelihood": "Unknown",
                "impact": "Requires assessment",
                "mitigation_measures": "Manual review required",
                "recommendation": "Retry analysis or manual assessment",
                "regulation_name": "Unknown Document",
                "algorithm_perspective": "Fallback due to parsing error",
                "reference": {
                    "source_text": analysis[:200] + "..." if len(analysis) > 200 else analysis,
                    "context": "Raw response from analysis",
                    "location": "Multiple sections",
                    "document_section": "Unknown"
                }
            }
            combined_risks.append(fallback_risk)
            total_risk_counts["medium_risk"] += 1
    for risk in combined_risks:
        category = risk.get("risk_category", "OTHER")
        category_counts[category] = category_counts.get(category, 0) + 1
    average_risk_level = calculate_average_risk_level(total_risk_counts)
    final_response = {
        "executive_risk_summary": {
            "total_risks_identified": len(combined_risks),
            "risk_distribution": total_risk_counts,
            "average_risk_level": average_risk_level,
            "most_critical_risks": [risk["risk_description"][:100] for risk in combined_risks[:3]],
            "algorithm_insights": "Multi-chunk analysis with reference tracking completed",
            "regulation_source": "Document Analysis"
        },
        "detailed_risk_analysis": combined_risks,
        "risk_categories": category_counts,
        "recommendations": [
            "Implement comprehensive risk monitoring system",
            "Establish regular risk assessment procedures",
            "Develop risk mitigation protocols based on identified source locations",
            "Create risk reporting framework with reference tracking"
        ]
    }
    await update_analysis_progress(request_id, "completed", len(chunks), len(chunks))
    return json.dumps(final_response)

async def save_document_to_db(document_id: str, content: str):
    try:
        async with await get_db_connection() as conn:
            await conn.execute("""
                INSERT INTO documents (document_id, content, content_length)
                VALUES ($1, $2, $3)
                ON CONFLICT (document_id) DO UPDATE SET
                content = EXCLUDED.content,
                content_length = EXCLUDED.content_length,
                updated_at = CURRENT_TIMESTAMP
            """, document_id, content, len(content))
            logger.info(f"Document {document_id} saved to database")
    except Exception as e:
        logger.error(f"Error saving document to database: {e}")

async def save_risk_analysis_to_db(request_id: str, document_id: str, sector: str,
                                sub_sector: str, entity_types: List[str],
                                countries: List[str], algorithm: Optional[Algorithm],
                                risk_analysis: str, risk_classification: Dict):
    try:
        algorithm_name = algorithm.name if algorithm else None
        algorithm_version = algorithm.version if algorithm else None
        algorithm_description = algorithm.description if algorithm else None
        async with await get_db_connection() as conn:
            await conn.execute("""
                INSERT INTO risk_analyses
                (request_id, document_id, sector, sub_sector, entity_types, countries,
                algorithm_name, algorithm_version, algorithm_description,
                risk_analysis, risk_classification, status)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            """, request_id, document_id, sector, sub_sector, entity_types,
                countries, algorithm_name, algorithm_version, algorithm_description,
                risk_analysis, json.dumps(risk_classification), 'completed')
            logger.info(f"Risk analysis {request_id} saved to database with algorithm: {algorithm_name}")
    except Exception as e:
        logger.error(f"Error saving risk analysis to database: {e}")

async def get_document_from_db(document_id: str):
    try:
        async with await get_db_connection() as conn:
            row = await conn.fetchrow("""
                SELECT document_id, content, content_length, created_at
                FROM documents WHERE document_id = $1
            """, document_id)
            return dict(row) if row else None
    except Exception as e:
        logger.error(f"Error getting document from database: {e}")
        return None

async def list_documents_from_db():
    try:
        async with await get_db_connection() as conn:
            rows = await conn.fetch("""
                SELECT document_id, content_length, created_at,
                LEFT(content, 200) as content_preview
                FROM documents ORDER BY created_at DESC
            """)
            return [dict(row) for row in rows]
    except Exception as e:
        logger.error(f"Error listing documents from database: {e}")
        return []

async def delete_document_from_db(document_id: str):
    try:
        async with await get_db_connection() as conn:
            result = await conn.execute("""
                DELETE FROM documents WHERE document_id = $1
            """, document_id)
            return result
    except Exception as e:
        logger.error(f"Error deleting document from database: {e}")
        return None

async def get_analysis_progress_from_db(request_id: str):
    try:
        async with await get_db_connection() as conn:
            row = await conn.fetchrow("""
                SELECT * FROM analysis_progress WHERE request_id = $1
            """, request_id)
            return dict(row) if row else None
    except Exception as e:
        logger.error(f"Error getting analysis progress: {e}")
        return None

async def process_urls_parallel(storj_urls, api_key):
    loop = asyncio.get_event_loop()
    tasks = []
    for url in storj_urls:
        task = loop.run_in_executor(thread_pool, download_and_process_single_url, url, api_key)
        tasks.append(task)
    try:
        results = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True),
            timeout=25
        )
    except asyncio.TimeoutError:
        logger.error("Processing URLs timed out")
        raise HTTPException(status_code=408, detail="Request timeout while processing files")
    successful_results = []
    for result in results:
        if isinstance(result, dict) and "error" not in result:
            successful_results.append(result)
    return successful_results

def download_and_process_single_url(url, api_key):
    try:
        content = download_from_storj_url(url)
        if content[:4] == b'%PDF':
            text = extract_text_from_pdf_fast(content)
        else:
            text = content.decode('utf-8', errors='replace')
        return {"url": url, "text": text, "content": content}
    except Exception as e:
        return {"error": str(e), "url": url}

def generate_risk_summary(risk_analysis_text, risk_classification):
    total_risks = risk_classification.get("total_risks_identified", 0)
    high_critical = risk_classification.get("risk_summary", {}).get("high", 0) + risk_classification.get("risk_summary", {}).get("critical", 0)
    risk_categories = []
    if "compliance" in risk_analysis_text.lower():
        risk_categories.append("regulatory compliance")
    if "security" in risk_analysis_text.lower() or "breach" in risk_analysis_text.lower():
        risk_categories.append("data security")
    if "bias" in risk_analysis_text.lower():
        risk_categories.append("algorithmic bias")
    if "financial" in risk_analysis_text.lower() or "cost" in risk_analysis_text.lower():
        risk_categories.append("financial impact")
    summary_lines = [
        f"Analysis identified {total_risks} distinct risks across {len(risk_categories)} major categories: {', '.join(risk_categories[:3])}.",
        f"{high_critical} risks are classified as high/critical severity requiring immediate management attention.",
        f"Primary risk drivers include regulatory non-compliance, potential discriminatory outcomes, and data security vulnerabilities.",
        f"Recommended actions focus on implementing robust audit procedures, automated compliance systems, and enhanced security controls.",
        f"Financial exposure is significant due to per-violation penalty structure and potential reputational damage costs."
    ]
    return " ".join(summary_lines)

def extract_risk_classification(analysis_text):
    try:
        if analysis_text.strip().startswith('{'):
            risk_data = json.loads(analysis_text)
            actual_risks_count = 0
            risk_distribution = {"low_risk": 0, "medium_risk": 0, "high_risk": 0, "critical_risk": 0}
            if "detailed_risk_analysis" in risk_data and isinstance(risk_data["detailed_risk_analysis"], list):
                actual_risks_count = len(risk_data["detailed_risk_analysis"])
                for risk in risk_data["detailed_risk_analysis"]:
                    if isinstance(risk, dict) and "risk_classification" in risk:
                        classification = risk["risk_classification"].lower()
                        if "low" in classification:
                            risk_distribution["low_risk"] += 1
                        elif "medium" in classification:
                            risk_distribution["medium_risk"] += 1
                        elif "high" in classification and "critical" not in classification:
                            risk_distribution["high_risk"] += 1
                        elif "critical" in classification:
                            risk_distribution["critical_risk"] += 1
            expected_total = actual_risks_count
            if "executive_risk_summary" in risk_data and "total_risks_identified" in risk_data["executive_risk_summary"]:
                expected_total = risk_data["executive_risk_summary"]["total_risks_identified"]
                if expected_total != actual_risks_count:
                    logger.warning(f"Mismatch: Expected {expected_total} risks but got {actual_risks_count} detailed risks")
                    expected_total = actual_risks_count
            return {
                "total_risks_identified": expected_total,
                "risk_distribution": risk_distribution,
                "risk_summary": {
                    "low": risk_distribution["low_risk"],
                    "medium": risk_distribution["medium_risk"],
                    "high": risk_distribution["high_risk"],
                    "critical": risk_distribution["critical_risk"]
                }
            }
        patterns = {
            "low_risk": [
                r'low[\s\-]?(risk|severity|impact)',
                r'minimal[\s\-]?(risk|impact|threat)',
                r'minor[\s\-]?(risk|concern|issue)',
                r'acceptable[\s\-]?risk'
            ],
            "medium_risk": [
                r'medium[\s\-]?(risk|severity|impact)',
                r'moderate[\s\-]?(risk|impact|threat)',
                r'substantial[\s\-]?(risk|concern)',
                r'manageable[\s\-]?risk'
            ],
            "high_risk": [
                r'high[\s\-]?(risk|severity|impact)',
                r'severe[\s\-]?(risk|impact|threat)',
                r'significant[\s\-]?(risk|concern|threat)',
                r'serious[\s\-]?(risk|threat)'
            ],
            "critical_risk": [
                r'critical[\s\-]?(risk|severity|impact)',
                r'extreme[\s\-]?(risk|threat)',
                r'catastrophic[\s\-]?(risk|impact)',
                r'maximum[\s\-]?risk'
            ]
        }
        risk_counts = {}
        for category, pattern_list in patterns.items():
            count = 0
            for pattern in pattern_list:
                matches = re.findall(pattern, analysis_text.lower())
                count += len(matches)
            risk_counts[category] = count
        total_found = sum(risk_counts.values())
        if total_found < 3:
            risk_counts["low_risk"] = max(risk_counts["low_risk"], 2)
            risk_counts["medium_risk"] = max(risk_counts["medium_risk"], 1)
            risk_counts["high_risk"] = max(risk_counts["high_risk"], 1)
        total_risks = sum(risk_counts.values())
        return {
            "total_risks_identified": max(total_risks, 3),
            "risk_distribution": risk_counts,
            "risk_summary": {
                "low": risk_counts["low_risk"],
                "medium": risk_counts["medium_risk"],
                "high": risk_counts["high_risk"],
                "critical": risk_counts["critical_risk"]
            }
        }
    except json.JSONDecodeError:
        return extract_risk_classification_fallback(analysis_text)

def extract_risk_classification_fallback(analysis_text):
    patterns = {
        "low_risk": [
            r'low[\s\-]?(risk|severity|impact)',
            r'minimal[\s\-]?(risk|impact|threat)',
            r'minor[\s\-]?(risk|concern|issue)',
            r'acceptable[\s\-]?risk'
        ],
        "medium_risk": [
            r'medium[\s\-]?(risk|severity|impact)',
            r'moderate[\s\-]?(risk|impact|threat)',
            r'substantial[\s\-]?(risk|concern)',
            r'manageable[\s\-]?risk'
        ],
        "high_risk": [
            r'high[\s\-]?(risk|severity|impact)',
            r'severe[\s\-]?(risk|impact|threat)',
            r'significant[\s\-]?(risk|concern|threat)',
            r'serious[\s\-]?(risk|threat)'
        ],
        "critical_risk": [
            r'critical[\s\-]?(risk|severity|impact)',
            r'extreme[\s\-]?(risk|threat)',
            r'catastrophic[\s\-]?(risk|impact)',
            r'maximum[\s\-]?risk'
        ]
    }
    risk_counts = {}
    for category, pattern_list in patterns.items():
        count = 0
        for pattern in pattern_list:
            matches = re.findall(pattern, analysis_text.lower())
            count += len(matches)
        risk_counts[category] = count
    total_found = sum(risk_counts.values())
    if total_found < 3:
        risk_counts["low_risk"] = max(risk_counts["low_risk"], 2)
        risk_counts["medium_risk"] = max(risk_counts["medium_risk"], 1)
        risk_counts["high_risk"] = max(risk_counts["high_risk"], 1)
    total_risks = sum(risk_counts.values())
    return {
        "total_risks_identified": max(total_risks, 3),
        "risk_distribution": risk_counts,
        "risk_summary": {
            "low": risk_counts["low_risk"],
            "medium": risk_counts["medium_risk"],
            "high": risk_counts["high_risk"],
            "critical": risk_counts["critical_risk"]
        }
    }

# Feedback processing functions
async def save_feedback_to_db(feedback: AnalysisFeedback) -> str:
    """Save user feedback to database"""
    feedback_id = f"fb_{int(time.time())}_{hash(str(time.time()))}"[-16:]

    try:
        async with await get_db_connection() as conn:
            # Insert main feedback record
            await conn.execute("""
                INSERT INTO user_feedback
                (feedback_id, request_id, overall_rating, feedback_type, algorithm_feedback,
                 reference_quality_rating, suggestions_for_improvement, user_id, user_email, additional_context)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            """, feedback_id, feedback.request_id, feedback.overall_rating.value,
                feedback.feedback_type.value, feedback.algorithm_feedback,
                feedback.reference_quality_rating.value if feedback.reference_quality_rating else None,
                feedback.suggestions_for_improvement, feedback.user_id, feedback.user_email,
                json.dumps(feedback.additional_context) if feedback.additional_context else None)

            # Insert risk-specific feedback
            for risk_feedback in feedback.risk_feedbacks:
                await conn.execute("""
                    INSERT INTO risk_feedback
                    (feedback_id, risk_id, feedback_type, rating, is_accurate,
                     suggested_severity, comments, suggested_mitigation)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                """, feedback_id, risk_feedback.risk_id, risk_feedback.feedback_type.value,
                    risk_feedback.rating.value if risk_feedback.rating else None,
                    risk_feedback.is_accurate, risk_feedback.suggested_severity,
                    risk_feedback.comments, risk_feedback.suggested_mitigation)

            # Insert missing risks
            for missing_risk in feedback.missing_risks:
                await conn.execute("""
                    INSERT INTO missing_risks (feedback_id, risk_description)
                    VALUES ($1, $2)
                """, feedback_id, missing_risk)

            logger.info(f"Feedback {feedback_id} saved successfully")

            # Trigger analytics update
            await update_feedback_analytics()

            return feedback_id

    except Exception as e:
        logger.error(f"Error saving feedback to database: {e}")
        raise HTTPException(status_code=500, detail="Failed to save feedback")

async def get_feedback_from_db(feedback_id: str):
    """Retrieve feedback by ID"""
    try:
        async with await get_db_connection() as conn:
            # Get main feedback
            feedback_row = await conn.fetchrow("""
                SELECT * FROM user_feedback WHERE feedback_id = $1
            """, feedback_id)

            if not feedback_row:
                return None

            # Get risk feedbacks
            risk_feedbacks = await conn.fetch("""
                SELECT * FROM risk_feedback WHERE feedback_id = $1
            """, feedback_id)

            # Get missing risks
            missing_risks = await conn.fetch("""
                SELECT risk_description FROM missing_risks WHERE feedback_id = $1
            """, feedback_id)

            return {
                "feedback": dict(feedback_row),
                "risk_feedbacks": [dict(row) for row in risk_feedbacks],
                "missing_risks": [row["risk_description"] for row in missing_risks]
            }

    except Exception as e:
        logger.error(f"Error retrieving feedback: {e}")
        return None

async def get_analysis_feedback_summary(request_id: str):
    """Get feedback summary for a specific analysis"""
    try:
        async with await get_db_connection() as conn:
            feedback_summary = await conn.fetchrow("""
                SELECT
                    COUNT(*) as total_feedbacks,
                    AVG(overall_rating) as avg_rating,
                    AVG(reference_quality_rating) as avg_reference_rating
                FROM user_feedback
                WHERE request_id = $1
            """, request_id)

            feedback_types = await conn.fetch("""
                SELECT feedback_type, COUNT(*) as count
                FROM user_feedback
                WHERE request_id = $1
                GROUP BY feedback_type
            """, request_id)

            risk_accuracy = await conn.fetch("""
                SELECT
                    is_accurate,
                    COUNT(*) as count
                FROM risk_feedback rf
                JOIN user_feedback uf ON rf.feedback_id = uf.feedback_id
                WHERE uf.request_id = $1 AND rf.is_accurate IS NOT NULL
                GROUP BY is_accurate
            """, request_id)

            return {
                "summary": dict(feedback_summary) if feedback_summary else {},
                "feedback_types": [dict(row) for row in feedback_types],
                "risk_accuracy": [dict(row) for row in risk_accuracy]
            }

    except Exception as e:
        logger.error(f"Error getting feedback summary: {e}")
        return {}

async def update_feedback_analytics():
    """Update feedback analytics for reporting"""
    try:
        async with await get_db_connection() as conn:
            # Clear existing analytics
            await conn.execute("DELETE FROM feedback_analytics")

            # Overall statistics
            overall_stats = await conn.fetchrow("""
                SELECT
                    COUNT(*) as total_feedbacks,
                    AVG(overall_rating) as avg_rating,
                    AVG(reference_quality_rating) as avg_ref_rating
                FROM user_feedback
            """)

            if overall_stats and overall_stats["total_feedbacks"] > 0:
                await conn.execute("""
                    INSERT INTO feedback_analytics (metric_name, count_value, metric_value, category)
                    VALUES
                        ('total_feedbacks', $1, NULL, 'overall'),
                        ('average_rating', NULL, $2, 'overall'),
                        ('average_reference_rating', NULL, $3, 'overall')
                """, overall_stats["total_feedbacks"],
                    float(overall_stats["avg_rating"]) if overall_stats["avg_rating"] else 0,
                    float(overall_stats["avg_ref_rating"]) if overall_stats["avg_ref_rating"] else 0)

            # Rating distribution
            rating_dist = await conn.fetch("""
                SELECT overall_rating, COUNT(*) as count
                FROM user_feedback
                GROUP BY overall_rating
            """)

            for row in rating_dist:
                await conn.execute("""
                    INSERT INTO feedback_analytics (metric_name, count_value, category)
                    VALUES ('rating_distribution', $1, $2)
                """, row["count"], f"rating_{row['overall_rating']}")

            # Feedback type distribution
            type_dist = await conn.fetch("""
                SELECT feedback_type, COUNT(*) as count
                FROM user_feedback
                GROUP BY feedback_type
            """)

            for row in type_dist:
                await conn.execute("""
                    INSERT INTO feedback_analytics (metric_name, count_value, category)
                    VALUES ('feedback_type_distribution', $1, $2)
                """, row["count"], row["feedback_type"])

            # Risk accuracy metrics
            accuracy_stats = await conn.fetchrow("""
                SELECT
                    COUNT(*) as total_risk_feedbacks,
                    SUM(CASE WHEN is_accurate = true THEN 1 ELSE 0 END) as accurate_count,
                    SUM(CASE WHEN is_accurate = false THEN 1 ELSE 0 END) as inaccurate_count
                FROM risk_feedback
                WHERE is_accurate IS NOT NULL
            """)

            if accuracy_stats and accuracy_stats["total_risk_feedbacks"] > 0:
                accuracy_rate = float(accuracy_stats["accurate_count"]) / float(accuracy_stats["total_risk_feedbacks"])
                await conn.execute("""
                    INSERT INTO feedback_analytics (metric_name, metric_value, count_value, category)
                    VALUES
                        ('risk_accuracy_rate', $1, $2, 'risk_accuracy'),
                        ('accurate_risks', NULL, $3, 'risk_accuracy'),
                        ('inaccurate_risks', NULL, $4, 'risk_accuracy')
                """, accuracy_rate, accuracy_stats["total_risk_feedbacks"],
                    accuracy_stats["accurate_count"], accuracy_stats["inaccurate_count"])

            logger.info("Feedback analytics updated successfully")

    except Exception as e:
        logger.error(f"Error updating feedback analytics: {e}")

async def analyze_feedback_for_improvements():
    """Analyze feedback to identify areas for improvement"""
    try:
        async with await get_db_connection() as conn:
            # Get low-rated analyses for review
            low_rated_analyses = await conn.fetch("""
                SELECT
                    uf.request_id,
                    uf.overall_rating,
                    uf.feedback_type,
                    uf.suggestions_for_improvement,
                    ra.algorithm_name,
                    ra.sector,
                    ra.risk_analysis
                FROM user_feedback uf
                JOIN risk_analyses ra ON uf.request_id = ra.request_id
                WHERE uf.overall_rating <= 2
                ORDER BY uf.created_at DESC
                LIMIT 20
            """)

            # Get frequently inaccurate risk types
            inaccurate_risks = await conn.fetch("""
                SELECT
                    rf.feedback_type,
                    COUNT(*) as total_feedback,
                    SUM(CASE WHEN rf.is_accurate = false THEN 1 ELSE 0 END) as inaccurate_count,
                    ARRAY_AGG(rf.comments) FILTER (WHERE rf.comments IS NOT NULL) as comments
                FROM risk_feedback rf
                WHERE rf.is_accurate = false
                GROUP BY rf.feedback_type
                HAVING COUNT(*) >= 3
                ORDER BY inaccurate_count DESC
            """)

            # Get common missing risks
            missing_risks_patterns = await conn.fetch("""
                SELECT
                    risk_description,
                    COUNT(*) as frequency
                FROM missing_risks
                GROUP BY risk_description
                HAVING COUNT(*) >= 2
                ORDER BY frequency DESC
                LIMIT 10
            """)

            return {
                "low_rated_analyses": [dict(row) for row in low_rated_analyses],
                "inaccurate_risk_types": [dict(row) for row in inaccurate_risks],
                "missing_risk_patterns": [dict(row) for row in missing_risks_patterns],
                "analysis_date": datetime.utcnow().isoformat()
            }

    except Exception as e:
        logger.error(f"Error analyzing feedback for improvements: {e}")
        return {}

# API Endpoints
@app.get("/")
async def root():
    return {"message": "Welcome to the Risk Analysis API. Visit /docs for API documentation."}

@app.get("/api/status", response_model=ApiStatusResponse)
async def check_api_status():
    return {
        "status": "operational",
        "message": "Risk Analysis API is running and operational"
    }

@app.post("/api/analyze/text")
async def analyze_risk_text(request: RiskAnalysisRequest):
    if not request.text:
        raise HTTPException(status_code=400, detail="Text input is required")
    api_key = get_api_key(request.api_key)
    if not api_key:
        raise HTTPException(status_code=400, detail="API key is required either in request or as environment variable")
    request_id = generate_unique_id()
    document_id = hashlib.md5(request.text.encode()).hexdigest()
    await save_document_to_db(document_id, request.text)
    risk_request = RiskAnalysisFileRequest(
        entityType=[],
        sector=request.sector,
        subSector=request.sub_sector,
        algorithm=request.algorithm
    )
    regulation_name = extract_regulation_name(request.text)
    prompt = build_risk_analysis_prompt(risk_request, regulation_name)
    risk_analysis = await analyze_document_risks_with_references(request.text, prompt, api_key, request_id)
    try:
        risk_analysis_json = json.loads(risk_analysis)
    except json.JSONDecodeError:
        risk_analysis_json = {
            "executive_risk_summary": {
                "total_risks_identified": 1,
                "risk_distribution": {"low_risk": 0, "medium_risk": 1, "high_risk": 0, "critical_risk": 0},
                "regulation_source": regulation_name or "Document Analysis"
            },
            "detailed_risk_analysis": [{
                "risk_id": str(uuid.uuid4()),
                "risk_description": "JSON parsing failed - manual review required",
                "risk_category": "OPERATIONAL",
                "regulation_name": regulation_name or "Unknown Document",
                "reference": {
                    "source_text": request.text[:200] + "..." if len(request.text) > 200 else request.text,
                    "context": "Full document context",
                    "location": "Beginning of document",
                    "document_section": "Document start"
                }
            }],
            "risk_categories": {"OPERATIONAL": 1},
            "recommendations": ["Retry analysis", "Manual review required", "Check document format"]
        }
    risk_classification = extract_risk_classification(risk_analysis)
    risk_summary = generate_risk_summary(risk_analysis, risk_classification)
    await save_risk_analysis_to_db(
        request_id, document_id, request.sector, request.sub_sector,
        [], request.countries, request.algorithm, risk_analysis, risk_classification
    )
    return JSONResponse(content={
        "risk_analysis": risk_analysis_json,
        "risk_classification": risk_classification,
        "risk_summary": risk_summary,
        "request_id": request_id,
        "document_id": document_id,
        "algorithm_used": request.algorithm.name if request.algorithm else None,
        "raw_text": request.text[:1000] + "..." if len(request.text) > 1000 else request.text,
        "reference_tracking": "enabled"
    })

@app.post("/api/analyze/file")
async def analyze_risk_file(request: RiskAnalysisFileRequest):
    try:
        api_key = get_api_key(request.api_key)
        if not api_key:
            raise HTTPException(status_code=400, detail="API key required")
        if not request.storj_urls:
            raise HTTPException(status_code=400, detail="No URLs provided")
        document_names = extract_document_names(request.storj_urls)
        processed_files = await process_urls_parallel(request.storj_urls, api_key)
        if not processed_files:
            raise HTTPException(status_code=400, detail="No files processed successfully")
        all_text = []
        regulation_names = []
        for i, file_result in enumerate(processed_files):
            if "text" in file_result:
                reg_name = extract_regulation_name(file_result['text'], file_result['url'])
                regulation_names.append(reg_name)
                doc_header = f"=== DOCUMENT {i+1}: {reg_name} ===\nSOURCE_URL: {file_result['url']}\n"
                all_text.append(f"{doc_header}{file_result['text']}")
        combined_text = "\n\n===DOCUMENT SEPARATOR===\n\n".join(all_text)
        document_id = hashlib.md5(combined_text.encode()).hexdigest()
        await save_document_to_db(document_id, combined_text)
        prompt_context = build_risk_analysis_prompt_multiple(request, regulation_names, document_names)
        request_id = generate_unique_id()
        risk_analysis = await analyze_document_risks_with_references(
            combined_text, prompt_context, api_key, request_id
        )
        try:
            risk_analysis_json = json.loads(risk_analysis)
        except json.JSONDecodeError:
            risk_analysis_json = {
                "executive_risk_summary": {
                    "total_risks_identified": 1,
                    "risk_distribution": {"low_risk": 0, "medium_risk": 1, "high_risk": 0, "critical_risk": 0},
                    "regulations_analyzed": regulation_names,
                    "documents_count": len(regulation_names)
                },
                "detailed_risk_analysis": [{
                    "risk_id": str(uuid.uuid4()),
                    "risk_description": "JSON parsing failed - manual review required",
                    "risk_category": "OPERATIONAL",
                    "regulation_name": regulation_names[0] if regulation_names else "Unknown",
                    "reference": {
                        "source_text": combined_text[:200] + "..." if len(combined_text) > 200 else combined_text,
                        "context": "Multiple files combined",
                        "location": "Beginning of combined document",
                        "document_section": "Document start",
                        "document_name": regulation_names[0] if regulation_names else "Unknown"
                    }
                }],
                "risk_categories": {"OPERATIONAL": 1},
                "document_specific_risks": {name: 0 for name in regulation_names},
                "recommendations": ["Retry analysis", "Manual review required", "Check document format"]
            }
        risk_classification = extract_risk_classification(risk_analysis)
        risk_summary = generate_risk_summary(risk_analysis, risk_classification)
        countries = []
        for location in request.locations:
            countries.extend(location.countries)
        await save_risk_analysis_to_db(
            request_id, document_id, request.sector, request.subSector,
            request.entityType, countries, request.algorithm, risk_analysis, risk_classification
        )
        return JSONResponse(content={
            "risk_analysis": risk_analysis_json,
            "risk_classification": risk_classification,
            "risk_summary": risk_summary,
            "request_id": request_id,
            "document_id": document_id,
            "raw_text": combined_text[:1000] + "..." if len(combined_text) > 1000 else combined_text,
            "analysis_type": "risk_focused_multiple_documents",
            "algorithm_used": request.algorithm.name if request.algorithm else None,
            "reference_tracking": "enabled",
            "processed_files": len(processed_files),
            "document_names": document_names,
            "regulation_names": regulation_names,
            "documents_analyzed": len(regulation_names)
        })
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Internal server error: {str(e)}")

@app.get("/api/documents")
async def list_documents():
    try:
        documents = await list_documents_from_db()
        formatted_docs = []
        for doc in documents:
            formatted_docs.append({
                "document_id": doc["document_id"],
                "content_preview": doc["content_preview"] + "..." if doc["content_preview"] else "",
                "content_length": doc["content_length"],
                "created_at": doc["created_at"].isoformat() if doc["created_at"] else None
            })
        return JSONResponse(content={
            "documents": formatted_docs,
            "total_count": len(formatted_docs)
        })
    except Exception as e:
        logger.error(f"Error listing documents: {e}")
        raise HTTPException(status_code=500, detail="Failed to list documents")

@app.get("/api/documents/{document_id}")
async def get_document(document_id: str):
    try:
        document = await get_document_from_db(document_id)
        if not document:
            raise HTTPException(status_code=404, detail="Document not found")
        return JSONResponse(content={
            "document_id": document["document_id"],
            "content": document["content"],
            "content_length": document["content_length"],
            "created_at": document["created_at"].isoformat() if document["created_at"] else None
        })
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting document: {e}")
        raise HTTPException(status_code=500, detail="Failed to get document")

@app.delete("/api/documents/{document_id}")
async def delete_document(document_id: str):
    try:
        result = await delete_document_from_db(document_id)
        if not result:
            raise HTTPException(status_code=404, detail="Document not found")
        return JSONResponse(content={
            "message": f"Document {document_id} deleted successfully"
        })
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error deleting document: {e}")
        raise HTTPException(status_code=500, detail="Failed to delete document")

@app.get("/api/analysis/status/{request_id}")
async def get_analysis_status(request_id: str):
    try:
        progress = await get_analysis_progress_from_db(request_id)
        if not progress:
            return {"status": "not_found", "request_id": request_id}
        return {
            "status": progress["status"],
            "request_id": request_id,
            "completion_percentage": progress["progress_percentage"],
            "completed_chunks": progress["completed_chunks"],
            "total_chunks": progress["total_chunks"],
            "created_at": progress["created_at"].isoformat() if progress["created_at"] else None,
            "updated_at": progress["updated_at"].isoformat() if progress["updated_at"] else None
        }
    except Exception as e:
        logger.error(f"Error getting analysis status: {e}")
        raise HTTPException(status_code=500, detail="Failed to get analysis status")

@app.get("/api/analysis/history")
async def get_analysis_history():
    try:
        async with await get_db_connection() as conn:
            rows = await conn.fetch("""
                SELECT ra.request_id, ra.document_id, ra.sector, ra.sub_sector, ra.entity_types, ra.countries, ra.status, ra.created_at,
                ra.risk_classification, ra.algorithm_name, ra.algorithm_version,
                ra.algorithm_description, d.content_length
                FROM risk_analyses ra
                JOIN documents d ON ra.document_id = d.document_id
                ORDER BY ra.created_at DESC
                LIMIT 50
            """)
            analyses = []
            for row in rows:
                analysis_data = {
                    "request_id": row["request_id"],
                    "document_id": row["document_id"],
                    "sector": row["sector"],
                    "sub_sector": row["sub_sector"],
                    "entity_types": row["entity_types"],
                    "countries": row["countries"],
                    "status": row["status"],
                    "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                    "risk_classification": row["risk_classification"],
                    "document_length": row["content_length"]
                }
                if row["algorithm_name"]:
                    analysis_data["algorithm"] = {
                        "name": row["algorithm_name"],
                        "version": row["algorithm_version"],
                        "description": row["algorithm_description"]
                    }
                analyses.append(analysis_data)
            return JSONResponse(content={
                "analyses": analyses,
                "total_count": len(analyses)
            })
    except Exception as e:
        logger.error(f"Error getting analysis history: {e}")
        raise HTTPException(status_code=500, detail="Failed to get analysis history")

@app.get("/api/analysis/{request_id}")
async def get_analysis_result(request_id: str):
    try:
        async with await get_db_connection() as conn:
            row = await conn.fetchrow("""
                SELECT ra.*, d.content, d.content_length
                FROM risk_analyses ra
                JOIN documents d ON ra.document_id = d.document_id
                WHERE ra.request_id = $1
            """, request_id)
            if not row:
                raise HTTPException(status_code=404, detail="Analysis not found")
            try:
                risk_analysis_json = json.loads(row["risk_analysis"])
            except json.JSONDecodeError:
                risk_analysis_json = {
                    "error": "Failed to parse stored risk analysis",
                    "raw_response": row["risk_analysis"]
                }
            result_data = {
                "request_id": row["request_id"],
                "document_id": row["document_id"],
                "sector": row["sector"],
                "sub_sector": row["sub_sector"],
                "entity_types": row["entity_types"],
                "countries": row["countries"],
                "risk_analysis": risk_analysis_json,
                "risk_classification": row["risk_classification"],
                "status": row["status"],
                "created_at": row["created_at"].isoformat() if row["created_at"] else None,
                "document_length": row["content_length"],
                "raw_text": row["content"][:1000] + "..." if len(row["content"]) > 1000 else row["content"]
            }
            if row["algorithm_name"]:
                result_data["algorithm"] = {
                    "name": row["algorithm_name"],
                    "version": row["algorithm_version"],
                    "description": row["algorithm_description"]
                }
            return JSONResponse(content=result_data)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting analysis result: {e}")
        raise HTTPException(status_code=500, detail="Failed to get analysis result")

@app.get("/health")
async def health_check():
    try:
        async with await get_db_connection() as conn:
            await conn.fetchval("SELECT 1")
        db_status = "healthy"
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
        db_status = "unhealthy"
    return JSONResponse(content={
        "status": "healthy" if db_status == "healthy" else "degraded",
        "database": db_status,
        "timestamp": datetime.utcnow().isoformat(),
        "service": "risk_analysis",
        "version": "1.0.0"
    })

@app.get("/api/stats")
async def get_stats():
    try:
        async with await get_db_connection() as conn:
            doc_count = await conn.fetchval("SELECT COUNT(*) FROM documents")
            analysis_count = await conn.fetchval("SELECT COUNT(*) FROM risk_analyses")
            recent_analyses = await conn.fetchval("""
                SELECT COUNT(*) FROM risk_analyses
                WHERE created_at > NOW() - INTERVAL '24 hours'
            """)
            sectors = await conn.fetch("""
                SELECT sector, COUNT(*) as count
                FROM risk_analyses
                GROUP BY sector
                ORDER BY count DESC
                LIMIT 10
            """)
            return JSONResponse(content={
                "total_documents": doc_count,
                "total_analyses": analysis_count,
                "recent_analyses_24h": recent_analyses,
                "top_sectors": [{"sector": row["sector"], "count": row["count"]} for row in sectors],
                "timestamp": datetime.utcnow().isoformat()
            })
    except Exception as e:
        logger.error(f"Error getting stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get statistics")

@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.detail,
            "status_code": exc.status_code,
            "timestamp": datetime.utcnow().isoformat()
        }
    )

@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unexpected error: {str(exc)}")
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "status_code": 500,
            "timestamp": datetime.utcnow().isoformat()
        }
    )

# Feedback API Endpoints
@app.post("/api/feedback", response_model=FeedbackResponse)
async def submit_feedback(feedback: AnalysisFeedback):
    """Submit feedback for a risk analysis"""
    try:
        # Validate that the request_id exists
        async with await get_db_connection() as conn:
            analysis_exists = await conn.fetchval("""
                SELECT EXISTS(SELECT 1 FROM risk_analyses WHERE request_id = $1)
            """, feedback.request_id)

            if not analysis_exists:
                raise HTTPException(status_code=404, detail="Analysis not found")

        feedback_id = await save_feedback_to_db(feedback)

        return FeedbackResponse(
            feedback_id=feedback_id,
            message="Feedback submitted successfully",
            status="success"
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error submitting feedback: {e}")
        raise HTTPException(status_code=500, detail="Failed to submit feedback")

@app.get("/api/feedback/{feedback_id}")
async def get_feedback(feedback_id: str):
    """Retrieve specific feedback by ID"""
    try:
        feedback_data = await get_feedback_from_db(feedback_id)

        if not feedback_data:
            raise HTTPException(status_code=404, detail="Feedback not found")

        return JSONResponse(content=feedback_data)

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error retrieving feedback: {e}")
        raise HTTPException(status_code=500, detail="Failed to retrieve feedback")

@app.get("/api/feedback/analysis/{request_id}")
async def get_analysis_feedback(request_id: str):
    """Get all feedback for a specific analysis"""
    try:
        feedback_summary = await get_analysis_feedback_summary(request_id)

        # Get detailed feedback records
        async with await get_db_connection() as conn:
            feedbacks = await conn.fetch("""
                SELECT
                    uf.*,
                    COUNT(rf.id) as risk_feedback_count,
                    COUNT(mr.id) as missing_risk_count
                FROM user_feedback uf
                LEFT JOIN risk_feedback rf ON uf.feedback_id = rf.feedback_id
                LEFT JOIN missing_risks mr ON uf.feedback_id = mr.feedback_id
                WHERE uf.request_id = $1
                GROUP BY uf.id, uf.feedback_id, uf.request_id, uf.overall_rating,
                         uf.feedback_type, uf.algorithm_feedback, uf.reference_quality_rating,
                         uf.suggestions_for_improvement, uf.user_id, uf.user_email,
                         uf.additional_context, uf.created_at, uf.updated_at
                ORDER BY uf.created_at DESC
            """, request_id)

        return JSONResponse(content={
            "request_id": request_id,
            "summary": feedback_summary,
            "feedbacks": [dict(feedback) for feedback in feedbacks]
        })

    except Exception as e:
        logger.error(f"Error getting analysis feedback: {e}")
        raise HTTPException(status_code=500, detail="Failed to get analysis feedback")

@app.get("/api/feedback/stats", response_model=FeedbackStats)
async def get_feedback_stats():
    """Get overall feedback statistics"""
    try:
        async with await get_db_connection() as conn:
            # Get analytics data
            analytics = await conn.fetch("""
                SELECT metric_name, metric_value, count_value, category
                FROM feedback_analytics
                ORDER BY calculated_at DESC
            """)

            # Get common issues from feedback
            common_issues = await conn.fetch("""
                SELECT
                    feedback_type,
                    COUNT(*) as frequency,
                    AVG(overall_rating) as avg_rating
                FROM user_feedback
                WHERE feedback_type != 'general'
                GROUP BY feedback_type
                HAVING COUNT(*) >= 2
                ORDER BY frequency DESC
                LIMIT 5
            """)

            # Get improvement suggestions
            suggestions = await conn.fetch("""
                SELECT suggestions_for_improvement
                FROM user_feedback
                WHERE suggestions_for_improvement IS NOT NULL
                AND suggestions_for_improvement != ''
                ORDER BY created_at DESC
                LIMIT 10
            """)

            # Process analytics data
            total_feedbacks = 0
            average_rating = 0.0
            feedback_distribution = {}

            for row in analytics:
                if row["metric_name"] == "total_feedbacks":
                    total_feedbacks = row["count_value"] or 0
                elif row["metric_name"] == "average_rating":
                    average_rating = float(row["metric_value"] or 0)
                elif row["metric_name"] == "rating_distribution":
                    feedback_distribution[row["category"]] = row["count_value"] or 0

            return FeedbackStats(
                total_feedbacks=total_feedbacks,
                average_rating=round(average_rating, 2),
                feedback_distribution=feedback_distribution,
                common_issues=[{
                    "type": row["feedback_type"],
                    "frequency": row["frequency"],
                    "avg_rating": round(float(row["avg_rating"]), 2)
                } for row in common_issues],
                improvement_suggestions=[row["suggestions_for_improvement"] for row in suggestions]
            )

    except Exception as e:
        logger.error(f"Error getting feedback stats: {e}")
        raise HTTPException(status_code=500, detail="Failed to get feedback statistics")

@app.get("/api/feedback/dashboard")
async def get_feedback_dashboard():
    """Get comprehensive feedback dashboard data"""
    try:
        async with await get_db_connection() as conn:
            # Recent feedback trends (last 30 days)
            daily_feedback = await conn.fetch("""
                SELECT
                    DATE(created_at) as feedback_date,
                    COUNT(*) as count,
                    AVG(overall_rating) as avg_rating
                FROM user_feedback
                WHERE created_at >= NOW() - INTERVAL '30 days'
                GROUP BY DATE(created_at)
                ORDER BY feedback_date DESC
            """)

            # Algorithm performance feedback
            algorithm_feedback = await conn.fetch("""
                SELECT
                    ra.algorithm_name,
                    COUNT(uf.id) as feedback_count,
                    AVG(uf.overall_rating) as avg_rating,
                    AVG(uf.reference_quality_rating) as avg_ref_rating
                FROM user_feedback uf
                JOIN risk_analyses ra ON uf.request_id = ra.request_id
                WHERE ra.algorithm_name IS NOT NULL
                GROUP BY ra.algorithm_name
                ORDER BY feedback_count DESC
            """)

            # Top issues by sector
            sector_issues = await conn.fetch("""
                SELECT
                    ra.sector,
                    uf.feedback_type,
                    COUNT(*) as issue_count,
                    AVG(uf.overall_rating) as avg_rating
                FROM user_feedback uf
                JOIN risk_analyses ra ON uf.request_id = ra.request_id
                WHERE uf.feedback_type != 'general'
                GROUP BY ra.sector, uf.feedback_type
                ORDER BY issue_count DESC
                LIMIT 15
            """)

            # Risk accuracy by category
            risk_accuracy_by_category = await conn.fetch("""
                SELECT
                    rf.feedback_type,
                    COUNT(*) as total_feedback,
                    SUM(CASE WHEN rf.is_accurate = true THEN 1 ELSE 0 END) as accurate_count,
                    AVG(CASE WHEN rf.is_accurate = true THEN 1.0 ELSE 0.0 END) as accuracy_rate
                FROM risk_feedback rf
                WHERE rf.is_accurate IS NOT NULL
                GROUP BY rf.feedback_type
                ORDER BY accuracy_rate DESC
            """)

            return JSONResponse(content={
                "daily_trends": [dict(row) for row in daily_feedback],
                "algorithm_performance": [dict(row) for row in algorithm_feedback],
                "sector_issues": [dict(row) for row in sector_issues],
                "risk_accuracy": [dict(row) for row in risk_accuracy_by_category],
                "generated_at": datetime.utcnow().isoformat()
            })

    except Exception as e:
        logger.error(f"Error getting feedback dashboard: {e}")
        raise HTTPException(status_code=500, detail="Failed to get feedback dashboard")

@app.get("/api/feedback/improvements")
async def get_improvement_analysis():
    """Get analysis of feedback for continuous improvement"""
    try:
        analysis = await analyze_feedback_for_improvements()
        return JSONResponse(content=analysis)
    except Exception as e:
        logger.error(f"Error getting improvement analysis: {e}")
        raise HTTPException(status_code=500, detail="Failed to get improvement analysis")
