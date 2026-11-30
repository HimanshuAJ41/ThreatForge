"""ThreatForge configuration."""
import os
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings

BASE_DIR = Path(__file__).resolve().parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # Flask
    FLASK_SECRET_KEY: str = "dev-secret-key-change-in-prod"
    FLASK_DEBUG: bool = True

    # File Upload
    MAX_FILE_SIZE_MB: int = 50
    ALLOWED_EXTENSIONS: set[str] = {".exe", ".dll", ".bin", ".ps1", ".bat", ".cmd", ".sh", ".vbs", ".xlsm", ".pdf", ".zip", ".apk", ".xls", ".xlsx", ".img", ".jpg", ".jpeg", ".png", ".log", ".txt", ".pcap", ".pcapng", ".csv", ".json", ".xml", ".yaml", ".yml", ".apk", ".apks", ".xapk"}
    UPLOAD_DIR: Path = BASE_DIR / "uploads"

    # Redis / Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/0"

    # Neo4j
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "threatforge123"

    # PostgreSQL
    POSTGRES_USER: str = "postgres"
    POSTGRES_PASSWORD: str = "postgres"
    POSTGRES_DB: str = "threatforge"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432

    # Elasticsearch
    ELASTICSEARCH_URL: str = "http://localhost:9200"
    ELASTICSEARCH_USER: str = ""
    ELASTICSEARCH_PASSWORD: str = ""

    # External APIs
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    ANTHROPIC_API_KEY: str = ""
    GROQ_API_KEY: str = ""
    AI_PROVIDER: str = "groq"
    MISP_URL: str = ""
    MISP_KEY: str = ""
    SOAR_API_URL: str = ""
    SOAR_API_KEY: str = ""


    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache()
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
