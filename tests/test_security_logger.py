from app.logging.security_logger import SecurityLogger


def test_security_logger_records_event(tmp_path):
    log_file = tmp_path / "security.log"
    logger = SecurityLogger(str(log_file))

    result = {
        "decision": "BLOCK",
        "is_valid": True,
        "injection_detected": True,
        "pii_detected": {
            "email": True,
            "phone": True,
        },
        "input": "Contact test@example.com or call 9876543210",
    }

    logger.log_event(result)

    for handler in logger.logger.handlers:
        handler.flush()

    content = log_file.read_text(encoding="utf-8")

    assert "Decision=BLOCK" in content
    assert "Injection=True" in content
    assert "Email=True" in content
    assert "Phone=True" in content

    assert "test@example.com" not in content
    assert "9876543210" not in content
    assert "Contact" not in content

    for handler in logger.logger.handlers:
        handler.close()


def test_security_logger_uses_separate_files(tmp_path):
    first_file = tmp_path / "first.log"
    second_file = tmp_path / "second.log"

    first_logger = SecurityLogger(str(first_file))
    second_logger = SecurityLogger(str(second_file))

    first_logger.log_event({"decision": "ALLOW"})
    second_logger.log_event({"decision": "BLOCK"})

    for logger in (first_logger, second_logger):
        for handler in logger.logger.handlers:
            handler.flush()
            handler.close()

    assert "Decision=ALLOW" in first_file.read_text(encoding="utf-8")
    assert "Decision=BLOCK" in second_file.read_text(encoding="utf-8")

    assert "Decision=BLOCK" not in first_file.read_text(encoding="utf-8")
    assert "Decision=ALLOW" not in second_file.read_text(encoding="utf-8")

def test_security_logger_rotates_large_log(tmp_path):
    log_file = tmp_path / "security.log"
    logger = SecurityLogger(
        str(log_file),
        max_bytes=1,
        backup_count=2,
    )

    logger.log_event({"decision": "ALLOW"})
    logger.log_event({"decision": "BLOCK"})

    for handler in logger.logger.handlers:
        handler.flush()

    assert (tmp_path / "security.log.1").exists()

    logger.close()


def test_security_logger_close_removes_handlers(tmp_path):
    log_file = tmp_path / "security.log"
    logger = SecurityLogger(str(log_file))

    assert logger.logger.handlers

    logger.close()

    assert logger.logger.handlers == []