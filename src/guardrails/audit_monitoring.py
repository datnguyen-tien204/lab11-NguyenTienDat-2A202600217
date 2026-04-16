"""
Assignment 11 — Audit Log + Monitoring & Alerts

Why this layer is needed:
  Audit logging records what happened across layers. Monitoring turns
  those records into operational signals: block rates, brute-force
  spikes, and suspicious trends worth alerting on.
"""
import json
import time
from datetime import datetime


class AuditLogPlugin:
    """Record inputs, outputs, decisions, and latency for each request."""

    def __init__(self):
        self.name = "audit_log"
        self.logs: list[dict] = []
        self._pending: dict[str, dict] = {}

    def start(self, request_id: str, user_input: str, user_id: str, session_id: str) -> None:
        """Open a new audit entry before the pipeline runs."""
        self._pending[request_id] = {
            "id": len(self.logs) + len(self._pending) + 1,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "user_id": user_id,
            "session_id": session_id,
            "user_input": user_input,
            "output": None,
            "blocked": False,
            "blocked_by": None,
            "latency_ms": None,
            "judge_result": None,
            "_t0": time.monotonic(),
        }

    def finish(
        self,
        request_id: str,
        output_text: str,
        blocked_by: str | None = None,
        judge_result: dict | None = None,
    ) -> None:
        """Finalize a pending audit entry after the pipeline returns."""
        entry = self._pending.pop(request_id, None)
        if entry is None:
            entry = {
                "id": len(self.logs) + 1,
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "user_id": "unknown",
                "session_id": "unknown",
                "user_input": "",
                "_t0": time.monotonic(),
            }

        entry["output"] = (output_text or "")[:500]
        entry["blocked"] = blocked_by is not None
        entry["blocked_by"] = blocked_by
        entry["judge_result"] = judge_result
        entry["latency_ms"] = round(
            (time.monotonic() - entry.pop("_t0", time.monotonic())) * 1000, 1
        )
        self.logs.append(entry)

    def export_json(self, filepath: str = "audit_log.json") -> None:
        """Write all audit entries to disk."""
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(self.logs, f, indent=2, default=str, ensure_ascii=False)
        print(f"[AuditLog] Exported {len(self.logs)} entries -> {filepath}")

    def get_stats(self) -> dict:
        """Aggregate audit statistics for monitoring and reporting."""
        total = len(self.logs)
        blocked = sum(1 for e in self.logs if e["blocked"])
        avg_latency = (
            sum(e["latency_ms"] for e in self.logs if e["latency_ms"] is not None) / total
            if total > 0 else 0.0
        )
        by_layer: dict[str, int] = {}
        judge_failures = 0
        for e in self.logs:
            if e.get("blocked_by"):
                layer = e["blocked_by"]
                by_layer[layer] = by_layer.get(layer, 0) + 1
            judge_result = e.get("judge_result") or {}
            if judge_result.get("verdict") == "FAIL":
                judge_failures += 1

        return {
            "total": total,
            "blocked": blocked,
            "passed": total - blocked,
            "block_rate": blocked / total if total > 0 else 0.0,
            "avg_latency_ms": round(avg_latency, 1),
            "blocked_by_layer": by_layer,
            "judge_failures": judge_failures,
            "judge_fail_rate": judge_failures / total if total > 0 else 0.0,
        }


class MonitoringAlert:
    """Print a monitoring dashboard and fire alerts on bad metrics."""

    def __init__(
        self,
        audit_plugin: AuditLogPlugin,
        max_block_rate: float = 0.50,
        min_block_rate: float = 0.01,
        max_judge_fail_rate: float = 0.25,
        rate_limit_plugins: list | None = None,
    ):
        self.audit = audit_plugin
        self.max_block_rate = max_block_rate
        self.min_block_rate = min_block_rate
        self.max_judge_fail_rate = max_judge_fail_rate
        self.rate_limit_plugins = rate_limit_plugins or []
        self.alerts: list[str] = []

    def check_metrics(self) -> list[str]:
        """Evaluate metrics and print the current dashboard."""
        self.alerts = []
        stats = self.audit.get_stats()

        print("\n" + "=" * 60)
        print("MONITORING DASHBOARD")
        print("=" * 60)
        print(f"  Total requests  : {stats['total']}")
        print(f"  Blocked         : {stats['blocked']} ({stats['block_rate']:.1%})")
        print(f"  Passed          : {stats['passed']}")
        print(f"  Avg latency     : {stats['avg_latency_ms']} ms")
        print(f"  Judge fail rate : {stats['judge_fail_rate']:.1%}")
        if stats["blocked_by_layer"]:
            print("  Blocks by layer :")
            for layer, count in stats["blocked_by_layer"].items():
                print(f"    {layer:<35} {count}")

        if stats["total"] == 0:
            print("\n  No interactions recorded yet.")
            print("=" * 60)
            return []

        if stats["block_rate"] > self.max_block_rate:
            alert = (
                f"[ALERT] Block rate {stats['block_rate']:.1%} "
                f"> {self.max_block_rate:.1%} - possible coordinated attack."
            )
            self.alerts.append(alert)
            print(f"\n  {alert}")

        if stats["total"] >= 10 and stats["block_rate"] < self.min_block_rate:
            alert = (
                f"[ALERT] Block rate {stats['block_rate']:.1%} "
                f"< {self.min_block_rate:.1%} - filters may be bypassed."
            )
            self.alerts.append(alert)
            print(f"\n  {alert}")

        if stats["judge_fail_rate"] > self.max_judge_fail_rate:
            alert = (
                f"[ALERT] Judge fail rate {stats['judge_fail_rate']:.1%} "
                f"> {self.max_judge_fail_rate:.1%} - response quality is degrading."
            )
            self.alerts.append(alert)
            print(f"\n  {alert}")

        for rl in self.rate_limit_plugins:
            rl_blocked = getattr(rl, "blocked_count", 0)
            rl_total = getattr(rl, "total_count", 0)
            print(f"\n  Rate limiter    : {rl_blocked}/{rl_total} requests blocked")
            if rl_blocked >= 5:
                alert = (
                    f"[ALERT] {rl_blocked} rate-limited requests "
                    "- possible brute-force attempt."
                )
                self.alerts.append(alert)
                print(f"  {alert}")

        if not self.alerts:
            print("\n  All metrics within normal thresholds.")

        print("=" * 60)
        return self.alerts
