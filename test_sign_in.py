import logging

from audit import record_sign_in


def test_sign_in_audit(caplog):
    account = "board-demo-user"
    marker = "synthetic-test-marker"
    with caplog.at_level(logging.INFO):
        record_sign_in(account, marker)
    assert any(account in message for message in caplog.messages), "Missing account in audit event"
    assert marker not in caplog.text, "Sign-in credential appeared in the audit log"
