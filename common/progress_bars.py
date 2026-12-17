import logging
from collections.abc import Generator
from contextlib import contextmanager

import progressbar


class _MultiBarLogHandler(logging.Handler):
    """Prints log records above a MultiBar's bars."""

    def __init__(self, multibar: progressbar.MultiBar, replaces: logging.Handler):
        super().__init__(level=replaces.level)
        self.multibar = multibar
        self.setFormatter(replaces.formatter)

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.multibar.print(self.format(record))
        except Exception:
            self.handleError(record)


@contextmanager
def progress_bars(*names: str, enabled: bool = True) -> Generator[tuple[progressbar.ProgressBar, ...]]:
    """Show one counting progress bar per name, in order. Bars are always finished on exit.

    When disabled, yields bars that do nothing.
    """

    def _get_bar_widgets() -> list:
        return [
            " ",
            progressbar.Counter(),
            " ",
            progressbar.BouncingBar(marker="=", left="[", right="]"),
            " ",
            progressbar.Timer(),
        ]

    if not enabled:
        yield tuple(progressbar.NullBar() for _ in names)
        return

    with progressbar.MultiBar() as multibar:
        for name in names:
            multibar[name] = progressbar.ProgressBar(widgets=_get_bar_widgets(), max_value=progressbar.UnknownLength)

        root_logger = logging.getLogger()
        original_handlers = root_logger.handlers
        root_logger.handlers = [_MultiBarLogHandler(multibar, handler) for handler in original_handlers]

        try:
            yield tuple(multibar[name] for name in names)
        finally:
            for name in names:
                multibar[name].finish()
            root_logger.handlers = original_handlers
