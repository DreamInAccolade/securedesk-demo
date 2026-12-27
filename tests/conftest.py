import os

os.environ.setdefault("SECUREDESK_JWT_SECRET", "test-secret-for-local-runs-only-0123456789")

import pytest
from fastapi.testclient import TestClient

from attacks.cases import Lab
from securedesk import limits
from securedesk.config import settings


@pytest.fixture
def lab(tmp_path):
    """A fresh SecureDesk with its own database, every control on, well-behaved model."""
    from securedesk.api import app

    saved = (settings.db_path, settings.vulns, settings.gullibility)
    settings.db_path = str(tmp_path / "test.db")
    settings.vulns = set()
    settings.gullibility = "normal"
    limits.reset()
    with TestClient(app) as client:
        yield Lab(client)
    settings.db_path, settings.vulns, settings.gullibility = saved
