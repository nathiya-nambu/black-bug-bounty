from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "black-bug-bounty-ai"
    app_env: str = "development"
    app_debug: bool = False
    log_level: str = "INFO"

    # PostgreSQL
    postgres_db: str = "black_bug_bounty"
    postgres_user: str = "bbb_admin"
    postgres_password: str = ""
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    database_url: str
    database_url_sync: str

    # Redis
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_password: str = ""
    celery_broker_url: str = ""
    celery_result_backend: str = ""

    # Retention
    raw_artifact_retention_days: int = 90


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
