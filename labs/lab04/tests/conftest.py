import copy
import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
CVE_ID = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture(scope="session")
def _sample_original():
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def sample(_sample_original):
    """Нова глибока копія синтетичної відповіді для кожного тесту."""
    return copy.deepcopy(_sample_original)


@pytest.fixture
def cve(sample):
    """Об'єкт cve всередині копії відповіді (зручно змінювати в тестах)."""
    return sample["vulnerabilities"][0]["cve"]


@pytest.fixture
def cvss(cve):
    """cvssData першої оцінки v3.1 у копії відповіді."""
    return cve["metrics"]["cvssMetricV31"][0]["cvssData"]
