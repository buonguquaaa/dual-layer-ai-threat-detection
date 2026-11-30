"""Runtime settings (12-factor: everything overridable through environment variables)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]          # .../backend
REPO_ROOT = BACKEND_DIR.parent                              # .../đè tem


def _first_existing(*candidates: Path) -> Path:
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="TDP_", env_file=".env", extra="ignore")

    app_name: str = "Dual-Layer AI Threat Detection Platform"
    environment: str = "dev"

    # --- storage -----------------------------------------------------------------
    # PostgreSQL in Docker (postgresql+asyncpg://...), SQLite for local dev & tests.
    database_url: str = f"sqlite+aiosqlite:///{(BACKEND_DIR / 'data' / 'tdp.db').as_posix()}"
    redis_url: str | None = None          # None -> in-process bus + in-memory sliding windows
    auto_create_schema: bool = True       # dev convenience; Docker runs `alembic upgrade head`

    # --- network engine (Engine A) -----------------------------------------------
    network_model_dir: Path = _first_existing(Path("/models/network"), REPO_ROOT / "outputs" / "models")
    network_default_bundle: str = "fpr02"
    network_samples_dir: Path = _first_existing(Path("/samples/network"), REPO_ROOT / "samples" / "network")
    suricata_mode: str = "auto"           # auto | native | wsl | off
    suricata_rules: str | None = None     # optional extra rules file for native mode
    max_upload_mb: int = 200

    # --- web engine (Engine B) ---------------------------------------------------
    web_model_dir: Path = BACKEND_DIR / "models" / "web"
    ensemble_weights: str = "learned"     # learned (calibration-split grid search, default) | fixed (spec 0.4/0.4/0.2)
    csic_path: Path | None = _first_existing(Path("/data/csic2010"), REPO_ROOT / "dataset" / "csic2010")
    nginx_access_log: Path | None = None  # e.g. /var/log/demo-nginx/access.log
    tail_from_start: bool = False
    geoip_db: Path | None = None          # GeoLite2-City.mmdb / GeoLite2-ASN.mmdb directory or file
    window_seconds: int = 60
    web_store_threshold: float = 0.50     # below MEDIUM (and no rule hit) -> counted, not stored
    rate_anomaly_rpm: int = 120           # RATE_ANOMALY threshold rule (requests / window)
    error_rate_threshold: float = 0.5     # HIGH_ERROR_RATE threshold rule
    error_rate_min_requests: int = 15

    # --- alerting ----------------------------------------------------------------
    alert_channel: str = "tdp:alerts"
    alert_min_severity: str = "MEDIUM"    # MEDIUM / HIGH / CRITICAL pushed over WebSocket
    alert_group_seconds: int = 300        # web alerts with same (ip, category, type) merge into one incident

    # --- security ----------------------------------------------------------------
    api_key: str | None = Field(default=None, description="If set, mutating endpoints need X-API-Key")
    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:8090", "http://127.0.0.1:5173"]

    @property
    def data_dir(self) -> Path:
        d = BACKEND_DIR / "data"
        d.mkdir(parents=True, exist_ok=True)
        return d


@lru_cache
def get_settings() -> Settings:
    return Settings()
