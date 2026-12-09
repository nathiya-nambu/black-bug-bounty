from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Application
    app_name: str = "black-bug-bounty-ai"
    app_version: str = "1.3.0"
    app_env: str = "development"
    app_debug: bool = False
    log_level: str = "INFO"
    backend_host: str = "0.0.0.0"
    backend_port: int = 8000
    frontend_url: str = "http://localhost:5173"

    # Authentication & JWT
    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 30
    jwt_refresh_token_expire_days: int = 7
    n8n_service_api_token: str = ""
    auth_login_max_attempts: int = 10
    auth_login_window_seconds: int = 300

    # PostgreSQL
    postgres_db: str = "black_bug_bounty"
    postgres_user: str = "bbb_admin"
    postgres_password: str = ""
    postgres_host: str = "postgres"
    postgres_port: int = 5432
    database_url: str
    database_url_sync: str

    # Redis & Celery Orchestrator
    redis_host: str = "redis"
    redis_port: int = 6379
    redis_password: str = ""
    celery_broker_url: str
    celery_result_backend: str
    orchestrator_max_step_retries: int = 3
    orchestrator_default_budget_seconds: int = 600

    # Local LLM (Ollama)
    ai_primary_provider: str = "ollama"
    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_default_model: str = "qwen2.5:1.5b"
    ollama_timeout_seconds: float = 45.0

    # WF-11 credential encryption (Fernet key generated with Fernet.generate_key())
    wf11_credential_encryption_key: str = ""

    # Scope Guardian defaults
    scope_allow_private_ips: bool = False
    scope_default_max_rps: float = 2.0
    scope_dns_timeout_seconds: int = 5
    scope_require_human_approval_active: bool = True

    # Retention
    raw_artifact_retention_days: int = 90

    @property
    def cors_origins(self) -> list[str]:
        origins = [self.frontend_url.rstrip("/")]
        if self.app_env == "development":
            for local_origin in ("http://127.0.0.1:5173", "http://localhost:5173"):
                if local_origin not in origins:
                    origins.append(local_origin)
        return origins


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
