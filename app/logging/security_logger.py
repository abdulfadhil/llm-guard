"""Privacy-conscious security event logging."""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


class SecurityLogger:
    """Record security decisions without logging raw user input."""

    def __init__(
        self,
        log_file: str = "logs/security.log",
        max_bytes: int = 1_000_000,
        backup_count: int = 3,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("Maximum log size must be greater than zero.")

        if backup_count < 0:
            raise ValueError("Backup count cannot be negative.")

        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)

        self.logger = logging.Logger(  # noqa: LOG001
            name="llm_guard.security",
            level=logging.INFO,
        )
        self.logger.propagate = False

        handler = RotatingFileHandler(
            log_path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )

        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s | %(levelname)s | %(message)s"
            )
        )

        self.logger.addHandler(handler)

    def log_event(self, result: dict[str, object]) -> None:
        """Log security metadata without recording sensitive input."""

        pii = result.get("pii_detected", {})

        if not isinstance(pii, dict):
            pii = {}

        self.logger.info(
            "Decision=%s | Valid=%s | Injection=%s | Email=%s | Phone=%s",
            result.get("decision"),
            result.get("is_valid"),
            result.get("injection_detected"),
            pii.get("email", False),
            pii.get("phone", False),
        )

    def close(self) -> None:
        """Close all file handlers."""

        for handler in self.logger.handlers[:]:
            handler.close()
            self.logger.removeHandler(handler)