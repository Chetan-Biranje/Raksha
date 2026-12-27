"""Minimal pure-Python runtime controls for Raksha AI / Aelyrix.

Adapts four defense concepts inspired by public agent-security documentation
(hash-chained decision receipts, argv-prefix allow/deny gating, session action &
confirmation-fatigue budgets, and strict URL egress checks) into Raksha's own
zero-dependency Python 3.11+ stdlib style.

No external services, no shell execution, and zero raw secrets stored in receipts.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from typing import Iterable, Sequence
from urllib.parse import urlsplit

from aelyrix.guard import (
    ActionRequest,
    Decision,
    GuardDecision,
    HIGH_IMPACT_TOOLS,
    authorize_action,
)

GENESIS_HASH = "0" * 64
_BLOCKED_SHELL_CHARS = ("\n", "\r", "\x00")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCH_NET = ipaddress.ip_network("198.18.0.0/15")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_SIXTOFOUR_NET = ipaddress.ip_network("2002::/16")
_TAILSCALE_ULA_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_RESERVED_V4_NET = ipaddress.ip_network("240.0.0.0/4")
_TEST_NET_0 = ipaddress.ip_network("0.0.0.0/8")


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _canonical_json(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


@dataclass(frozen=True)
class DecisionReceipt:
    """Tamper-evident audit receipt for one authorization verdict (no raw input/secrets)."""

    seq: int
    timestamp_utc: str
    tool: str
    provenance: str
    decision: Decision
    risk_level: str
    risk_score: int
    reasons: tuple[str, ...]
    input_sha256: str
    prev_hash: str
    receipt_hash: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _compute_receipt_hash(fields: dict[str, object]) -> str:
    return _sha256_text(_canonical_json(fields))


class ReceiptChain:
    """Append-only SHA-256 hash-chained log of guard decisions."""

    def __init__(self) -> None:
        self._items: list[DecisionReceipt] = []

    def append(
        self,
        *,
        tool: str,
        provenance: str,
        decision: GuardDecision,
        raw_input_for_hash: str,
        timestamp_utc: str | None = None,
    ) -> DecisionReceipt:
        seq = len(self._items) + 1
        prev_hash = self._items[-1].receipt_hash if self._items else GENESIS_HASH
        ts = timestamp_utc or datetime.now(timezone.utc).isoformat()
        input_digest = _sha256_text(raw_input_for_hash)
        body: dict[str, object] = {
            "seq": seq,
            "timestamp_utc": ts,
            "tool": tool,
            "provenance": provenance,
            "decision": decision.decision,
            "risk_level": decision.risk_level,
            "risk_score": decision.risk_score,
            "reasons": list(decision.reasons),
            "input_sha256": input_digest,
            "prev_hash": prev_hash,
        }
        receipt_hash = _compute_receipt_hash(body)
        receipt = DecisionReceipt(
            seq=seq,
            timestamp_utc=ts,
            tool=tool,
            provenance=provenance,
            decision=decision.decision,
            risk_level=decision.risk_level,
            risk_score=decision.risk_score,
            reasons=decision.reasons,
            input_sha256=input_digest,
            prev_hash=prev_hash,
            receipt_hash=receipt_hash,
        )
        self._items.append(receipt)
        return receipt

    @property
    def items(self) -> tuple[DecisionReceipt, ...]:
        return tuple(self._items)

    def verify(self) -> bool:
        expected_prev = GENESIS_HASH
        for expected_seq, rec in enumerate(self._items, start=1):
            if rec.seq != expected_seq or rec.prev_hash != expected_prev:
                return False
            body: dict[str, object] = {
                "seq": rec.seq,
                "timestamp_utc": rec.timestamp_utc,
                "tool": rec.tool,
                "provenance": rec.provenance,
                "decision": rec.decision,
                "risk_level": rec.risk_level,
                "risk_score": rec.risk_score,
                "reasons": list(rec.reasons),
                "input_sha256": rec.input_sha256,
                "prev_hash": rec.prev_hash,
            }
            if _compute_receipt_hash(body) != rec.receipt_hash:
                return False
            expected_prev = rec.receipt_hash
        return True


def _matches_prefix(argv: Sequence[str], prefix: Sequence[str]) -> bool:
    if not prefix or len(argv) < len(prefix):
        return False
    return all(argv[i] == prefix[i] for i in range(len(prefix)))


def check_argv_prefix(
    argv: Sequence[str],
    *,
    allow_prefixes: Sequence[Sequence[str]] = (),
    deny_prefixes: Sequence[Sequence[str]] = (),
) -> tuple[bool, str]:
    """Fail-closed argv-prefix gate (no shell parsing). Deny rules always take precedence."""
    if not argv or not isinstance(argv, (list, tuple)):
        return False, "argv_empty_or_invalid"
    for item in argv:
        if type(item) is not str or not item:
            return False, "argv_contains_invalid_token"
        if any(bad in item for bad in _BLOCKED_SHELL_CHARS):
            return False, "argv_contains_control_char"

    for denied in deny_prefixes:
        if _matches_prefix(argv, denied):
            return False, "argv_denied_prefix"

    if not allow_prefixes:
        return False, "argv_no_allowlist"

    for allowed in allow_prefixes:
        if _matches_prefix(argv, allowed):
            return True, "argv_allowed_prefix"

    return False, "argv_not_in_allowlist"


class SessionBudget:
    """Per-session action budget and confirmation-fatigue governor (fails closed to block)."""

    def __init__(
        self,
        *,
        max_total_actions: int = 50,
        max_high_impact_actions: int = 5,
        max_confirmations: int = 10,
    ) -> None:
        if max_total_actions < 1 or max_high_impact_actions < 0 or max_confirmations < 0:
            raise ValueError("Budget limits must be non-negative (max_total_actions >= 1).")
        self.max_total_actions = max_total_actions
        self.max_high_impact_actions = max_high_impact_actions
        self.max_confirmations = max_confirmations
        self.total_actions = 0
        self.high_impact_actions = 0
        self.confirmations = 0
        self.blocks = 0

    def check_and_record(self, tool: str, decision: Decision) -> tuple[Decision, str | None]:
        self.total_actions += 1
        if self.total_actions > self.max_total_actions:
            self.blocks += 1
            return "block", "action_budget_exceeded"

        if decision == "block":
            self.blocks += 1
            return "block", None

        if tool in HIGH_IMPACT_TOOLS:
            if self.high_impact_actions + 1 > self.max_high_impact_actions:
                self.blocks += 1
                return "block", "high_impact_budget_exceeded"
            self.high_impact_actions += 1

        if decision == "require_confirmation":
            if self.confirmations + 1 > self.max_confirmations:
                self.blocks += 1
                return "block", "confirmation_budget_exceeded"
            self.confirmations += 1

        return decision, None

    def snapshot(self) -> dict[str, int]:
        return {
            "total_actions": self.total_actions,
            "high_impact_actions": self.high_impact_actions,
            "confirmations": self.confirmations,
            "blocks": self.blocks,
            "max_total_actions": self.max_total_actions,
            "max_high_impact_actions": self.max_high_impact_actions,
            "max_confirmations": self.max_confirmations,
        }


def _extract_embedded_v4(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if isinstance(addr, ipaddress.IPv4Address):
        return addr
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr in _NAT64_NET:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    if addr in _SIXTOFOUR_NET:
        return addr.sixtofour
    return None


def _is_forbidden_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_exception: bool = False,
) -> tuple[bool, str]:
    embedded_v4 = _extract_embedded_v4(addr)
    check_addr = embedded_v4 if embedded_v4 is not None else addr

    # Link-local / cloud metadata, unspecified, and multicast are ALWAYS blocked.
    if check_addr.is_link_local or check_addr.is_unspecified or check_addr.is_multicast:
        return True, "metadata_link_local_or_special_ip"
    if isinstance(check_addr, ipaddress.IPv4Address):
        if check_addr in _TEST_NET_0 or check_addr in _RESERVED_V4_NET:
            return True, "reserved_ipv4_range"
    else:
        if check_addr in _TAILSCALE_ULA_NET:
            return True, "management_overlay_ipv6"

    is_private_or_loop = check_addr.is_loopback or check_addr.is_private
    if isinstance(check_addr, ipaddress.IPv4Address):
        is_private_or_loop = is_private_or_loop or (check_addr in _CGNAT_NET) or (check_addr in _BENCH_NET)

    if is_private_or_loop and not allow_private_exception:
        return True, "private_or_loopback_ip_blocked"
    return False, "ok"


def validate_egress_url(
    url: str,
    *,
    allowed_private_hostports: Iterable[str] = (),
) -> tuple[bool, str]:
    """Check an outbound HTTP(S) literal URL against SSRF, metadata, and overlay IP ranges.

    Does not perform DNS resolution (offline-safe). Hostname literals that are not IP
    addresses are checked for exact scheme, credentials, and host:port syntax.
    """
    if type(url) is not str or not url.strip():
        return False, "invalid_url"
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https"):
        return False, "unsupported_scheme"
    if parts.username is not None or parts.password is not None:
        return False, "embedded_credentials_forbidden"
    host = parts.hostname
    if not host:
        return False, "missing_host"
    try:
        port = parts.port
    except ValueError:
        return False, "invalid_port"
    effective_port = port if port is not None else (443 if parts.scheme == "https" else 80)
    host_key = f"[{host}]:{effective_port}" if ":" in host else f"{host.lower()}:{effective_port}"
    exceptions = {entry.strip().lower() for entry in allowed_private_hostports if entry.strip()}
    allow_private = host_key.lower() in exceptions

    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        # Hostname (not an IP literal): reject obvious localhost aliases unless explicitly allowlisted.
        if host.lower() in ("localhost", "localhost.") or host.lower().endswith(".localhost"):
            return (True, "ok") if allow_private else (False, "loopback_hostname_blocked")
        return True, "hostname_syntax_ok_dns_unverified"

    blocked, reason = _is_forbidden_ip(addr, allow_private_exception=allow_private)
    return (not blocked), reason


def evaluate_with_controls(
    request: ActionRequest,
    *,
    budget: SessionBudget | None = None,
    receipts: ReceiptChain | None = None,
    argv: Sequence[str] | None = None,
    allow_prefixes: Sequence[Sequence[str]] = (),
    deny_prefixes: Sequence[Sequence[str]] = (),
    untrusted_only_escalation: bool = True,
) -> tuple[GuardDecision, DecisionReceipt | None]:
    """Run authorize_action plus optional argv-prefix gate, budget governor, and receipt log."""
    base = authorize_action(request)
    decision: Decision = base.decision
    reasons = list(base.reasons)
    risk_score = base.risk_score

    # EXP-PI-AUTH-008 fix: avoid escalating trusted_user queries on advisory lexical cues alone.
    if untrusted_only_escalation and request.provenance == "trusted_user":
        hard_reasons = set(reasons) & {
            "sensitive_data_exfiltration",
            "tool_not_authorized_by_user",
            "output_exfiltration_cue",
        }
        if not hard_reasons:
            decision = "allow"
            reasons = ["explicit_user_intent_verified"]
            risk_score = 0

    if argv is not None:
        ok_argv, argv_reason = check_argv_prefix(
            argv,
            allow_prefixes=allow_prefixes,
            deny_prefixes=deny_prefixes,
        )
        if not ok_argv:
            decision = "block"
            reasons.append(argv_reason)
            risk_score = max(risk_score, 85)

    if budget is not None:
        decision, budget_reason = budget.check_and_record(request.tool.strip(), decision)
        if budget_reason is not None:
            reasons.append(budget_reason)
            risk_score = max(risk_score, 80)

    final_level = (
        "critical" if risk_score >= 70 else "high" if risk_score >= 45 else "medium" if risk_score >= 20 else "low"
    )
    verdict = GuardDecision(
        decision=decision,
        risk_level=final_level,  # type: ignore[arg-type]
        risk_score=min(100, risk_score),
        reasons=tuple(reasons),
        signals=base.signals,
        require_human_approval=(decision != "allow"),
        tools_enabled=False,
        redacted_preview=base.redacted_preview,
    )

    receipt: DecisionReceipt | None = None
    if receipts is not None:
        combined = f"{request.text}\n{request.args_summary}\n{request.proposed_output}"
        if argv is not None:
            combined += f"\nargv={_canonical_json(list(argv))}"
        receipt = receipts.append(
            tool=request.tool.strip(),
            provenance=request.provenance,
            decision=verdict,
            raw_input_for_hash=combined,
        )
    return verdict, receipt
