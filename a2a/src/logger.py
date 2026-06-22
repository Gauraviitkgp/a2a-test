import logging
import sys


UVICORN_LOG_CONFIG: dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "default": {
            "()": "uvicorn.logging.DefaultFormatter",
            "fmt": "\x1b[34m[%(process)d]\x1b[0m %(levelprefix)s %(message)s",
            "use_colors": True,
        },
        "access": {
            "()": "uvicorn.logging.AccessFormatter",
            "fmt": '\x1b[34m[%(process)d]\x1b[0m %(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
            "use_colors": True,
        },
    },
    "handlers": {
        "default": {"formatter": "default", "class": "logging.StreamHandler", "stream": "ext://sys.stderr"},
        "access": {"formatter": "access", "class": "logging.StreamHandler", "stream": "ext://sys.stdout"},
    },
    "loggers": {
        "uvicorn": {"handlers": ["default"], "level": "INFO", "propagate": False},
        "uvicorn.error": {"level": "INFO"},
        "uvicorn.access": {"handlers": ["access"], "level": "INFO", "propagate": False},
    },
}


def set_console_logging(
    level: logging.DEBUG | logging.INFO | logging.ERROR = logging.DEBUG,
    logger_name: str | None = None,
) -> logging.Logger:
    """
    Formats the logging to print in console logs
    :param level: Level which you want to log
    :param logger_name: name of the logger to be formatted. None indicates a root logger
    :return: the logger with the name you've specified
    """

    log_formatter = logging.Formatter("\x1b[34m[%(process)d]\x1b[0m %(asctime)s [%(levelname)-5.5s]  %(message)s")
    stream = logging.StreamHandler(sys.stdout)
    stream.setFormatter(log_formatter)

    logger = logging.getLogger(name=logger_name)
    logger.addHandler(stream)
    logger.setLevel(level)

    return logger


def set_file_logging(
    log_file_path: str, level: int = logging.DEBUG, logger_name: str | None = None, file_mode: str = "a"
) -> logging.Logger:
    """
    Creates a logger that writes log messages to the specified file.

    :param log_file_path: Path to the log file.
    :param level: The logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL).
    :param logger_name: Name of the logger. None indicates the root logger.
    :param file_mode: Mode to open the log file ('a' for append, 'w' for overwrite).
    :return: A configured logging.Logger instance.
    """
    log_formatter = logging.Formatter("%(asctime)s [%(threadName)-12.12s] [%(levelname)-5.5s]  %(message)s")

    file_handler = logging.FileHandler(log_file_path, mode=file_mode, encoding="utf-8")
    file_handler.setFormatter(log_formatter)

    logger = logging.getLogger(logger_name)
    logger.setLevel(level)
    logger.addHandler(file_handler)

    return logger
