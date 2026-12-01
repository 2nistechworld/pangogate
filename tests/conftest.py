import os
import sys
import tempfile
from pathlib import Path

# Must be set before app.main is imported (it creates the session key in DATA_DIR)
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="plex-access-test-")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
