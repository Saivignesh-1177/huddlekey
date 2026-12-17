"""Phase 4: counters and latency histograms in the Prometheus text format.

Stdlib only, thread safe, one registry per Huddlekey instance. Labels are kept to
bounded sets (operation, outcome, HTTP path and status, policy effect and rule
id from the pinned policy), never tokens, tenants' values or callers' input.
"""

from __future__ import annotations

import threading

# Seconds. Fine at the low end because the interesting numbers are 0.1 to 50 ms.
BUCKETS = (0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)
BATCH_BUCKETS = (1, 2, 4, 8, 16, 32, 64, 128, 256, 512)


def _esc(v: str) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _labels(names: tuple, values: tuple) -> str:
    if not names:
        return ""
    return "{" + ",".join(f'{n}="{_esc(v)}"' for n, v in zip(names, values)) + "}"


class Metrics:
    def __init__(self):
        self._lock = threading.Lock()
        self._help: dict[str, tuple[str, str, tuple]] = {}   # name -> (type, help, label names)
        self._counters: dict[str, dict[tuple, float]] = {}
        self._gauges: dict[str, object] = {}
        self._hist: dict[str, tuple[tuple, dict[tuple, list]]] = {}
        self.counter("huddlekey_tokenize_total", "Tokenize calls by mode and outcome.", ("mode", "outcome"))
        self.counter("huddlekey_detokenize_total", "Detokenize calls by outcome.", ("outcome",))
        self.counter("huddlekey_policy_decisions_total", "KAUTILYA decisions by effect and rule id.",
                     ("effect", "rule"))
        self.counter("huddlekey_http_requests_total", "Gateway HTTP requests by path and status.", ("path", "code"))
        self.histogram("huddlekey_http_request_seconds", "Gateway request latency.", ("path",))
        self.histogram("huddlekey_op_seconds", "Tokenize, detokenize and redact latency, durable.", ("op",))
        self.histogram("huddlekey_ledger_batch_entries", "Entries per KHIPU group commit.", (), BATCH_BUCKETS)
        self.histogram("huddlekey_ledger_commit_seconds", "Time to make one KHIPU batch durable.", ())

    # --- registration --------------------------------------------------------
    def counter(self, name: str, help_: str, labels: tuple = ()) -> None:
        self._help[name] = ("counter", help_, labels)
        self._counters.setdefault(name, {})

    def histogram(self, name: str, help_: str, labels: tuple = (), buckets: tuple = BUCKETS) -> None:
        self._help[name] = ("histogram", help_, labels)
        self._hist.setdefault(name, (buckets, {}))

    def gauge(self, name: str, help_: str, fn) -> None:
        """A gauge read at scrape time from `fn()`."""
        self._help[name] = ("gauge", help_, ())
        self._gauges[name] = fn

    # --- updates ---------------------------------------------------------------
    def inc(self, name: str, *labels, by: float = 1) -> None:
        with self._lock:
            c = self._counters[name]
            c[labels] = c.get(labels, 0) + by

    def observe(self, name: str, value: float, *labels) -> None:
        buckets, series = self._hist[name]
        with self._lock:
            s = series.get(labels)
            if s is None:
                s = series[labels] = [0] * len(buckets) + [0, 0.0]   # bucket counts, count, sum
            for i, b in enumerate(buckets):
                if value <= b:
                    s[i] += 1
            s[-2] += 1
            s[-1] += value

    def value(self, name: str, *labels) -> float:
        with self._lock:
            if name in self._counters:
                return self._counters[name].get(labels, 0)
            buckets, series = self._hist[name]
            s = series.get(labels)
            return s[-2] if s else 0

    # --- exposition -------------------------------------------------------------
    def render(self) -> str:
        out: list[str] = []
        with self._lock:
            for name, (kind, help_, lnames) in sorted(self._help.items()):
                out.append(f"# HELP {name} {help_}")
                out.append(f"# TYPE {name} {kind}")
                if kind == "counter":
                    for lv, v in sorted(self._counters[name].items()):
                        out.append(f"{name}{_labels(lnames, lv)} {v:g}")
                elif kind == "gauge":
                    try:
                        v = float(self._gauges[name]())
                    except Exception:  # noqa: BLE001  (a gauge must never break the scrape)
                        v = float("nan")
                    out.append(f"{name} {v:g}")
                else:
                    buckets, series = self._hist[name]
                    for lv, s in sorted(series.items()):
                        for i, b in enumerate(buckets):
                            out.append(f"{name}_bucket{_labels(lnames + ('le',), lv + (f'{b:g}',))} {s[i]}")
                        out.append(f"{name}_bucket{_labels(lnames + ('le',), lv + ('+Inf',))} {s[-2]}")
                        out.append(f"{name}_count{_labels(lnames, lv)} {s[-2]}")
                        out.append(f"{name}_sum{_labels(lnames, lv)} {s[-1]:.6f}")
        return "\n".join(out) + "\n"
