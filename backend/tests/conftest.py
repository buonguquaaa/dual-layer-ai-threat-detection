from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
sys.path.insert(0, str(BACKEND))

_tmp = Path(tempfile.mkdtemp(prefix="tdp-test-"))
os.environ.setdefault("TDP_DATABASE_URL", f"sqlite+aiosqlite:///{(_tmp / 'test.db').as_posix()}")
os.environ.setdefault("TDP_WEB_MODEL_DIR", str(BACKEND / "models" / "web"))
os.environ.setdefault("TDP_NETWORK_MODEL_DIR", str(REPO / "outputs" / "models"))
os.environ.setdefault("TDP_NETWORK_SAMPLES_DIR", str(REPO / "samples" / "network"))
os.environ.setdefault("TDP_SURICATA_MODE", "off")
os.environ["TDP_REDIS_URL"] = ""
os.environ.pop("TDP_API_KEY", None)

SAMPLES = REPO / "samples" / "network"
MODELS = REPO / "outputs" / "models"


def pytest_configure(config):
    config.addinivalue_line("markers", "slow: trains a model (tens of seconds)")


@pytest.fixture(scope="session")
def registry():
    if not (MODELS / "system_traffic_ids_fpr02.joblib").exists():
        pytest.skip("network bundles not present (outputs/models)")
    from app.engines.network.bundles import BundleRegistry
    return BundleRegistry(MODELS)


@pytest.fixture(scope="session")
def web_model_dir():
    d = BACKEND / "models" / "web"
    if not (d / "current.json").exists():
        pytest.skip("web ensemble not trained (python -m app.ml.train)")
    return d


@pytest.fixture(scope="module")
def client(web_model_dir):
    from fastapi.testclient import TestClient

    from app.core.config import get_settings
    get_settings.cache_clear()
    os.environ["TDP_REDIS_URL"] = ""
    from app.main import app
    with TestClient(app) as c:
        yield c
