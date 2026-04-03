"""
AI Log Analyzer - Intelligent Anomaly Detection
Real-time log monitoring system using Claude AI for intelligent pattern recognition,
anomaly detection, and automated incident response recommendations.
Processes application logs to identify issues before they impact users.
"""

import asyncio
import json
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, asdict
from collections import defaultdict
import re

import anthropic
from fastapi import FastAPI, BackgroundTasks
from pydantic import BaseModel
import asyncpg
import redis.asyncio as aioredis

logging.basicConfig(
    level=logging.INFO,
    format='{"timestamp": "%(asctime)s", "level": "%(levelname)s", "service": "ai-log-analyzer", "message": "%(message)s"}',
)
logger = logging.getLogger(__name__)


@dataclass
class LogEntry:
    """Structured log entry"""
    timestamp: datetime
    level: str
    service: str
    message: str
    context: Dict[str, Any]
    trace_id: Optional[str] = None


@dataclass
class Anomaly:
    """Detected anomaly with AI analysis"""
    anomaly_id: str
    detected_at: datetime
    severity: str  # critical, high, medium, low
    category: str  # error_spike, latency_increase, unusual_pattern
    description: str
    affected_services: List[str]
    log_samples: List[str]
    ai_analysis: str
    recommended_actions: List[str]
    confidence: float


class LogPatternAnalyzer:
    """
    Analyzes log patterns using statistical baselines and AI intelligence
    Detects anomalies by comparing current patterns to historical norms
    """
    
    def __init__(self, redis_client: aioredis.Redis):
        self.redis = redis_client
        
        # Statistical thresholds for anomaly detection
        self.error_rate_threshold = 0.05  # 5% error rate triggers analysis
        self.latency_increase_threshold = 2.0  # 2x normal latency
        self.volume_spike_threshold = 3.0  # 3x normal volume
    
    async def analyze_window(
        self,
        logs: List[LogEntry],
        window_minutes: int = 5
    ) -> Optional[Dict[str, Any]]:
        """
        Analyzes logs from time window for anomalies
        Returns statistical analysis if anomalies detected
        """
        if not logs:
            return None
        
        # Calculate current window statistics
        stats = self._calculate_statistics(logs)
        
        # Fetch historical baseline from Redis
        baseline = await self._get_baseline_stats(window_minutes)
        
        # Compare current vs baseline
        anomalies_detected = self._detect_statistical_anomalies(stats, baseline)
        
        if anomalies_detected:
            # Update baseline with current data
            await self._update_baseline(stats, window_minutes)
            
            return {
                "current": stats,
                "baseline": baseline,
                "anomalies": anomalies_detected,
                "logs": logs
            }
        
        # No anomalies - just update baseline
        await self._update_baseline(stats, window_minutes)
        return None
    
    def _calculate_statistics(self, logs: List[LogEntry]) -> Dict[str, Any]:
        """Computes statistical metrics for log window"""
        total = len(logs)
        
        level_counts = defaultdict(int)
        service_counts = defaultdict(int)
        error_messages = []
        
        for log in logs:
            level_counts[log.level] += 1
            service_counts[log.service] += 1
            
            if log.level in ["ERROR", "CRITICAL"]:
                error_messages.append(log.message)
        
        return {
            "total_logs": total,
            "error_count": level_counts.get("ERROR", 0) + level_counts.get("CRITICAL", 0),
            "error_rate": (level_counts.get("ERROR", 0) + level_counts.get("CRITICAL", 0)) / max(total, 1),
            "level_distribution": dict(level_counts),
            "service_distribution": dict(service_counts),
            "unique_services": len(service_counts),
            "error_samples": error_messages[:10]
        }
    
    async def _get_baseline_stats(self, window_minutes: int) -> Dict[str, float]:
        """Retrieves historical baseline statistics from Redis"""
        key = f"baseline:{window_minutes}m"
        
        data = await self.redis.get(key)
        if data:
            return json.loads(data)
        
        # Default baseline if no history
        return {
            "avg_error_rate": 0.01,
            "avg_total_logs": 1000,
            "avg_services": 5
        }
    
    async def _update_baseline(self, current_stats: Dict, window_minutes: int):
        """Updates baseline using exponential moving average"""
        key = f"baseline:{window_minutes}m"
        
        baseline = await self._get_baseline_stats(window_minutes)
        
        # Exponential moving average (alpha = 0.2 for smooth baseline)
        alpha = 0.2
        updated = {
            "avg_error_rate": alpha * current_stats["error_rate"] + (1 - alpha) * baseline["avg_error_rate"],
            "avg_total_logs": alpha * current_stats["total_logs"] + (1 - alpha) * baseline["avg_total_logs"],
            "avg_services": alpha * current_stats["unique_services"] + (1 - alpha) * baseline["avg_services"]
        }
        
        await self.redis.setex(key, 86400, json.dumps(updated))  # 24h TTL
    
    def _detect_statistical_anomalies(
        self,
        current: Dict[str, Any],
        baseline: Dict[str, float]
    ) -> List[Dict[str, Any]]:
        """Detects anomalies by comparing current stats to baseline"""
        anomalies = []
        
        # Error rate spike
        if current["error_rate"] > baseline["avg_error_rate"] * 5 and current["error_rate"] > self.error_rate_threshold:
            anomalies.append({
                "type": "error_spike",
                "severity": "high" if current["error_rate"] > 0.2 else "medium",
                "current_value": current["error_rate"],
                "baseline_value": baseline["avg_error_rate"],
                "multiplier": current["error_rate"] / max(baseline["avg_error_rate"], 0.001)
            })
        
        # Volume spike
        if current["total_logs"] > baseline["avg_total_logs"] * self.volume_spike_threshold:
            anomalies.append({
                "type": "volume_spike",
                "severity": "medium",
                "current_value": current["total_logs"],
                "baseline_value": baseline["avg_total_logs"],
                "multiplier": current["total_logs"] / max(baseline["avg_total_logs"], 1)
            })
        
        # Service availability (new services appearing or disappearing)
        if abs(current["unique_services"] - baseline["avg_services"]) > 3:
            anomalies.append({
                "type": "service_change",
                "severity": "low",
                "current_value": current["unique_services"],
                "baseline_value": baseline["avg_services"]
            })
        
        return anomalies


class ClaudeAnomalyAnalyzer:
    """
    AI-powered anomaly analyzer using Claude
    Provides intelligent insights and remediation recommendations
    """
    
    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = "claude-sonnet-4-20250514"
    
    async def analyze_anomaly(
        self,
        anomaly_data: Dict[str, Any]
    ) -> Tuple[str, List[str], float]:
        """
        Uses Claude to analyze detected anomaly
        Returns: (description, recommended_actions, confidence)
        """
        prompt = self._build_analysis_prompt(anomaly_data)
        
        try:
            message = await asyncio.to_thread(
                self.client.messages.create,
                model=self.model,
                max_tokens=1500,
                temperature=0.2,
                messages=[{"role": "user", "content": prompt}],
                system="You are an expert SRE analyzing system logs for incidents. Provide clear, actionable insights."
            )
            
            response = message.content[0].text if message.content else "{}"
            return self._parse_analysis(response)
            
        except Exception as e:
            logger.error(f"AI analysis failed: {str(e)}")
            return ("Analysis unavailable", [], 0.5)
    
    def _build_analysis_prompt(self, data: Dict[str, Any]) -> str:
        """Constructs analysis prompt with anomaly context"""
        current = data["current"]
        baseline = data["baseline"]
        detected = data["anomalies"]
        logs = data["logs"][:20]  # Sample logs
        
        anomaly_summary = "\n".join([
            f"- {a['type']}: {a['severity']} severity ({a['current_value']:.2f} vs baseline {a['baseline_value']:.2f})"
            for a in detected
        ])
        
        error_samples = "\n".join([
            f"- {log.level}: {log.message[:100]}"
            for log in logs if log.level in ["ERROR", "CRITICAL"]
        ][:10])
        
        return f"""Analyze this system anomaly detected in production logs:

ANOMALIES DETECTED:
{anomaly_summary}

CURRENT METRICS:
- Total logs: {current['total_logs']}
- Error rate: {current['error_rate']:.2%}
- Services affected: {current['unique_services']}

BASELINE (NORMAL):
- Avg logs: {baseline['avg_total_logs']:.0f}
- Avg error rate: {baseline['avg_error_rate']:.2%}

ERROR SAMPLES:
{error_samples or "No errors in sample"}

SERVICE DISTRIBUTION:
{json.dumps(current['service_distribution'], indent=2)}

Provide analysis in JSON format:
{{
  "root_cause": "Brief explanation of likely cause",
  "impact": "User/business impact assessment",
  "recommended_actions": ["action1", "action2", "action3"],
  "confidence": 0.85
}}"""
    
    def _parse_analysis(self, response: str) -> Tuple[str, List[str], float]:
        """Parses Claude's JSON response"""
        try:
            cleaned = response.strip()
            if "```json" in cleaned:
                cleaned = cleaned.split("```json")[1].split("```")[0].strip()
            
            data = json.loads(cleaned)
            
            description = f"{data.get('root_cause', 'Unknown')}. Impact: {data.get('impact', 'Unknown')}"
            actions = data.get('recommended_actions', [])
            confidence = float(data.get('confidence', 0.5))
            
            return description, actions, confidence
            
        except Exception as e:
            logger.warning(f"Failed to parse AI response: {e}")
            return ("AI analysis parsing failed", [], 0.0)


class AlertingSystem:
    """
    Manages anomaly alerts and notifications
    Implements rate limiting to prevent alert fatigue
    """
    
    def __init__(self, db_pool: asyncpg.Pool, redis_client: aioredis.Redis):
        self.db = db_pool
        self.redis = redis_client
        
        # Alert rate limiting (max 1 alert per category per 15 minutes)
        self.alert_cooldown_minutes = 15
    
    async def create_alert(self, anomaly: Anomaly) -> bool:
        """
        Creates alert if not in cooldown period
        Returns True if alert was created
        """
        # Check cooldown
        cooldown_key = f"alert_cooldown:{anomaly.category}"
        if await self.redis.exists(cooldown_key):
            logger.info(f"Alert suppressed (cooldown): {anomaly.category}")
            return False
        
        # Store alert in database
        async with self.db.acquire() as conn:
            await conn.execute("""
                INSERT INTO anomaly_alerts (
                    anomaly_id, detected_at, severity, category,
                    description, affected_services, ai_analysis,
                    recommended_actions, confidence
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            """, 
                anomaly.anomaly_id,
                anomaly.detected_at,
                anomaly.severity,
                anomaly.category,
                anomaly.description,
                anomaly.affected_services,
                anomaly.ai_analysis,
                anomaly.recommended_actions,
                anomaly.confidence
            )
        
        # Set cooldown
        await self.redis.setex(
            cooldown_key,
            self.alert_cooldown_minutes * 60,
            "1"
        )
        
        logger.info(f"Alert created: {anomaly.anomaly_id} ({anomaly.severity})")
        return True


# FastAPI application
app = FastAPI(title="AI Log Analyzer")

# Global state (initialize on startup)
redis_client: Optional[aioredis.Redis] = None
db_pool: Optional[asyncpg.Pool] = None
pattern_analyzer: Optional[LogPatternAnalyzer] = None
ai_analyzer: Optional[ClaudeAnomalyAnalyzer] = None
alerting: Optional[AlertingSystem] = None


@app.on_event("startup")
async def startup():
    """Initialize services on startup"""
    global redis_client, db_pool, pattern_analyzer, ai_analyzer, alerting
    
    # Initialize Redis
    redis_client = await aioredis.from_url("redis://localhost:6379")
    
    # Initialize PostgreSQL
    db_pool = await asyncpg.create_pool(
        host="localhost",
        database="log_analyzer",
        user="postgres",
        password="password",
        min_size=5,
        max_size=20
    )
    
    # Create tables
    async with db_pool.acquire() as conn:
        await conn.execute("""
            CREATE TABLE IF NOT EXISTS anomaly_alerts (
                anomaly_id VARCHAR(255) PRIMARY KEY,
                detected_at TIMESTAMPTZ NOT NULL,
                severity VARCHAR(50) NOT NULL,
                category VARCHAR(100) NOT NULL,
                description TEXT,
                affected_services TEXT[],
                ai_analysis TEXT,
                recommended_actions TEXT[],
                confidence FLOAT,
                created_at TIMESTAMPTZ DEFAULT NOW()
            );
            
            CREATE INDEX IF NOT EXISTS idx_alerts_detected ON anomaly_alerts(detected_at DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON anomaly_alerts(severity, detected_at DESC);
        """)
    
    # Initialize analyzers
    pattern_analyzer = LogPatternAnalyzer(redis_client)
    ai_analyzer = ClaudeAnomalyAnalyzer(api_key="your-api-key")
    alerting = AlertingSystem(db_pool, redis_client)
    
    logger.info("AI Log Analyzer initialized")


class LogBatch(BaseModel):
    """Batch of logs for analysis"""
    logs: List[Dict[str, Any]]


@app.post("/logs/ingest")
async def ingest_logs(batch: LogBatch, background_tasks: BackgroundTasks):
    """
    Ingests log batch and triggers analysis
    Processes asynchronously to avoid blocking
    """
    log_entries = [
        LogEntry(
            timestamp=datetime.fromisoformat(log["timestamp"]),
            level=log["level"],
            service=log["service"],
            message=log["message"],
            context=log.get("context", {}),
            trace_id=log.get("trace_id")
        )
        for log in batch.logs
    ]
    
    # Analyze in background
    background_tasks.add_task(analyze_logs, log_entries)
    
    return {"status": "accepted", "logs_received": len(log_entries)}


async def analyze_logs(logs: List[LogEntry]):
    """
    Main analysis workflow:
    1. Statistical pattern analysis
    2. AI-powered root cause analysis
    3. Alert creation if anomaly detected
    """
    # Run pattern analysis
    anomaly_data = await pattern_analyzer.analyze_window(logs, window_minutes=5)
    
    if not anomaly_data:
        return  # No anomalies detected
    
    # Get AI analysis
    description, actions, confidence = await ai_analyzer.analyze_anomaly(anomaly_data)
    
    # Determine severity
    max_severity = max(
        (a["severity"] for a in anomaly_data["anomalies"]),
        key=lambda s: ["low", "medium", "high", "critical"].index(s)
    )
    
    # Create anomaly object
    anomaly = Anomaly(
        anomaly_id=f"anom_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
        detected_at=datetime.now(),
        severity=max_severity,
        category=anomaly_data["anomalies"][0]["type"],
        description=description,
        affected_services=list(anomaly_data["current"]["service_distribution"].keys()),
        log_samples=anomaly_data["current"]["error_samples"][:5],
        ai_analysis=description,
        recommended_actions=actions,
        confidence=confidence
    )
    
    # Create alert
    await alerting.create_alert(anomaly)


@app.get("/alerts/recent")
async def get_recent_alerts(limit: int = 10):
    """Retrieves recent anomaly alerts"""
    async with db_pool.acquire() as conn:
        rows = await conn.fetch("""
            SELECT * FROM anomaly_alerts
            ORDER BY detected_at DESC
            LIMIT $1
        """, limit)
    
    return {
        "alerts": [dict(row) for row in rows],
        "total": len(rows)
    }


@app.get("/health")
async def health_check():
    """Service health check"""
    return {
        "status": "healthy",
        "service": "ai-log-analyzer",
        "timestamp": datetime.now().isoformat()
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
