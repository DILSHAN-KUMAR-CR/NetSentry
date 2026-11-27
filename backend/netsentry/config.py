import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path.cwd() / ".env")
DATA = Path(os.getenv("NETSENTRY_DATA", "var")).resolve()
DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
DATABASE = os.getenv("DATABASE_URL", "sqlite:///" + (DATA / "netsentry.db").as_posix())
MAX_BYTES = 16 * 1024 * 1024
MAX_PACKETS = 100_000
SESSION_SECONDS = 8 * 3600
SECURE_COOKIE = os.getenv("COOKIE_SECURE", "false").lower() == "true"

