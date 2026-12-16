import os
import tempfile
from pathlib import Path

os.environ["TESTING"] = "true"
os.environ["ENV"] = "test"
os.environ["LOGIN_MAX_ATTEMPTS"] = "50"
os.environ.setdefault(
    "NETRIQ_AUDIT_ANCHOR_FILE",
    str(Path(tempfile.gettempdir()) / f"netriq_pytest_anchors_{os.getpid()}.jsonl"),
)

