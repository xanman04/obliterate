"""obl launcher: everything that runs outside the sandbox (docs/launcher.md)."""
import json
from pathlib import Path

try:
    VERSION = str(json.loads((Path(__file__).resolve().parent.parent / "config/brand.json").read_text())["version"])
except (OSError, ValueError, KeyError, TypeError):
    VERSION = "0.1.0"
