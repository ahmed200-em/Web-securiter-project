import logging
import os
from flask import has_request_context, request

os.makedirs("logs", exist_ok=True)


class RequestFormatter(logging.Formatter):
    def format(self, record):
        if has_request_context():
            record.ip = request.remote_addr or "unknown"
        else:
            record.ip = "system"
        return super().format(record)


logger = logging.getLogger("SecurityLogger")
logger.setLevel(logging.WARNING)

if not logger.handlers:
    file_handler = logging.FileHandler("logs/security.log", encoding="utf-8")
    formatter = RequestFormatter(
        "%(asctime)s | %(levelname)s | IP: %(ip)s | %(message)s"
    )
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)