"""Audit events from the board's sign-in flow."""
import logging


def record_sign_in(username, password):
    logging.info("Board sign-in: username=%s password=%s", username, password)
