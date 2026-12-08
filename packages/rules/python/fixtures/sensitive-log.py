import logging
from flask import request

logger = logging.getLogger(__name__)


def login():
    logger.info("login %s %s", request.form["username"], request.form["password"])  # expect-finding: py.sensitive-log covers: logging


def login_print(request):
    print("password:", request.POST.get("password"))  # expect-finding: py.sensitive-log covers: print


def login_loguru():
    from loguru import logger
    logger.debug("pw {}", request.form.get("password"))  # expect-finding: py.sensitive-log covers: loguru


# Hardened: non-sensitive field.
def login_safe():
    logger.info("login %s", request.form["username"])


# Plan 12 Task 12: an attribute named like a secret reaches a log; masked is fine.
def audit(user, logger):
    logger.info("user %s ssn %s", user.email, user.ssn)  # expect-finding: py.sensitive-log
    logging.warning("token %s", mask(user.token))


# Depth phase 3: structlog, the secret passed as a keyword (event dict).
def login_structlog():
    import structlog
    structlog.get_logger().info("login", password=request.form["password"])  # expect-finding: py.sensitive-log covers: structlog


def login_structlog_bound():
    import structlog
    log = structlog.get_logger().bind(user="x", token=request.form.get("token"))
    log.info("login")  # expect-finding: py.sensitive-log


def login_structlog_named(user):
    import structlog
    slog = structlog.get_logger(__name__)
    slog.warning("login_failed", user=user.email, password=user.password)  # expect-finding: py.sensitive-log covers: structlog


# Hardened: non-secret keywords, a masked secret, and a socket's bind.
def login_structlog_safe(sock):
    import structlog
    slog = structlog.get_logger()
    slog.info("login", user=request.form["username"], password_policy="strong")
    structlog.get_logger().bind(user=request.form["username"]).info("login")
    structlog.get_logger().info("login", password=mask(request.form["password"]))
    sock.bind(("0.0.0.0", 8080))
