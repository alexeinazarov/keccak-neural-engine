"""Hosted-only progress. A file seen on disk is not a verified recording."""
import stat
from threading import Event, Thread
from time import monotonic_ns


class ReceiptWatch:
    """Sample only the workload result's file type and nonempty status.

    All elapsed times use the parent's monotonic clock. Neither the trace
    bundle nor the receipt's contents are opened here. No timer changes,
    retries, clock alignment or runtime placement assertions.
    """
    def __init__(self, path, emit):
        self.path, self.emit = path, emit
        self.stop = Event()
        self.thread = None

    def _state(self):
        try:
            s = self.path.lstat()
            if not stat.S_ISREG(s.st_mode):
                return 'NOT_REGULAR'
            return 'PRESENT' if s.st_size > 0 else 'EMPTY'
        except FileNotFoundError:
            return 'ABSENT'
        except Exception:
            return 'UNAVAILABLE'

    def _log(self, line):
        try:
            self.emit(line)
        except Exception:
            pass

    def _sample(self):
        state = self._state()
        ms = (monotonic_ns() - self.start) // 1_000_000
        return state, ms

    def _observe(self):
        for i in range(1, 17):
            if self.stop.wait(10):
                return
            state, ms = self._sample()
            if self.stop.is_set():
                return
            if state == 'PRESENT' and self.first is None:
                self.first = ms
            if self.first == ms or i % 3 == 0:
                self._log(f'Recorder pending at +{ms} ms; CPU receipt={state} (visibility only).')

    def __enter__(self):
        self.initial, self.first = self._state(), None
        self.start = monotonic_ns()
        try:
            self.thread = Thread(target=self._observe, daemon=True)
            self.thread.start()
        except Exception:
            self.thread = None
        return self

    def __exit__(self, kind, value, tb):
        self.stop.set()
        try:
            elapsed = (monotonic_ns() - self.start) // 1_000_000
            if self.thread is not None:
                self.thread.join(timeout=1)
                if self.thread.is_alive():
                    self._log('Receipt polling did not finish; no visibility inference.')
                    return False
            final = self._state()
            if self.thread is None:
                phase = 'POLLING_UNAVAILABLE'
            elif self.initial != 'ABSENT':
                phase = 'UNCERTAIN_BASELINE'
            elif self.first is not None and 0 <= self.first <= elapsed:
                phase = f'SEEN_AT_{self.first}_MS; return gap={elapsed-self.first} ms'
            else:
                phase = 'NOT_SEEN_WHILE_PENDING'
            self._log(f'CPU receipt visibility: before={self.initial}; after={final}; '
                      f'sample={phase}. File presence is not validation.')
        except Exception:
            self._log('Receipt polling unavailable; no visibility inference.')
        return False
