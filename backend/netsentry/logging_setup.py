"""Small JSON event formatter used by the API and the queue worker."""

import json
import logging
from datetime import UTC, datetime


class Events(logging.Formatter):
    def format(self, record):
        event = {
            "time": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for key in ("route", "status_code", "elapsed_ms", "capture_id"):
            if hasattr(record, key):
                event[key] = getattr(record, key)
        if record.exc_info:
            event["exception"] = record.exc_info[0].__name__
        return json.dumps(event, ensure_ascii=True)


def configure():
    logger = logging.getLogger("netsentry")
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(Events())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
