from textwrap import dedent

import pytest

from vulntrace import log_review


def test_cites_parameter_copy_and_call():
    matches = list(log_review.matches(dedent("""\
        import logging as audit

        class Board:
            def sign_in(self, *, password):
                value = password
                audit.warning("Credential: %s", value)
    """)))
    hit, = matches
    assert hit["rule"] == "PY-CREDENTIAL-LOG"
    assert (hit["line"], hit["column"]) == (6, 9)
    assert hit["trace"] == [
        {"line": 4, "label": "Parameter: password"},
        {"line": 5, "label": "Local copy: value"},
        {"line": 6, "label": "Logging call: audit.warning"},
    ]


@pytest.mark.parametrize("source", [
    'def sign_in(password): logging.info("password omitted")',
    'def sign_in(password): logging.info("present=%s", bool(password))',
    'def sign_in(password):\n    password = "[redacted]"\n    logging.info(password)',
    'def sign_in(password):\n    value = password\n    value = 0\n    logging.info(value)',
    'def sign_in(password, logging): logging.info(password)',
    'logging = other\n def_invalid',  # Malformed files still reach Ruff in a normal scan.
    'logging = other\ndef sign_in(password): logging.info(password)',
    'def sign_in(password):\n    process(password := None)\n    logging.info(password)',
    'def sign_in(password):\n    def inner(password): logging.info(password)',
])
def test_no_trace(source):
    assert list(log_review.matches("import logging\n" + source)) == []
