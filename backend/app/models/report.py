"""SQLAlchemy models for Report and IOC storage."""
from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Float, ForeignKey, JSON
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class Report(Base):
    """Malware analysis report model."""
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    file_id = Column(String(64), unique=True, nullable=False, index=True)
    sha256 = Column(String(64), nullable=False, index=True)
    md5 = Column(String(32), nullable=False)
    filename = Column(String(255), nullable=False)
    file_size = Column(Integer, nullable=False)
    file_type = Column(String(50))

    # Analysis results (JSON)
    static_analysis = Column(JSON)
    enrichment = Column(JSON)
    yara_matches = Column(JSON)
    threat_score = Column(JSON)
    reverse_engineering = Column(JSON)
    sandbox_report = Column(JSON)

    # AI-generated report
    ai_report = Column(Text)

    # Scoring
    score = Column(Float, default=0.0)
    severity = Column(String(20), default="LOW")

    # Timestamps
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)

    # Relationships
    iocs = relationship("IOC", back_populates="report", cascade="all, delete-orphan")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "file_id": self.file_id,
            "sha256": self.sha256,
            "md5": self.md5,
            "filename": self.filename,
            "file_size": self.file_size,
            "file_type": self.file_type,
            "static_analysis": self.static_analysis,
            "enrichment": self.enrichment,
            "yara_matches": self.yara_matches,
            "threat_score": self.threat_score,
            "reverse_engineering": self.reverse_engineering,
            "sandbox_report": self.sandbox_report,
            "ai_report": self.ai_report,
            "score": self.score,
            "severity": self.severity,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }


class IOC(Base):
    """Indicator of Compromise model."""
    __tablename__ = "iocs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    report_id = Column(Integer, ForeignKey("reports.id"), nullable=False, index=True)
    ioc_type = Column(String(50), nullable=False, index=True)  # ip, domain, url, hash, email, etc.
    value = Column(String(512), nullable=False, index=True)
    confidence = Column(Float, default=0.0)
    source = Column(String(100))  # static, virustotal, abuseipdb, urlhaus, yara
    tags = Column(JSON, default=list)
    first_seen = Column(DateTime, default=datetime.utcnow)

    # Relationship
    report = relationship("Report", back_populates="iocs")

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "report_id": self.report_id,
            "type": self.ioc_type,
            "value": self.value,
            "confidence": self.confidence,
            "source": self.source,
            "tags": self.tags,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
        }