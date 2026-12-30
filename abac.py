"""
abac.py - Attribute-Based Access Control Policy Engine

Chính sách bắt buộc của bài lab:

    ALLOW IF  Client.Role == 'Publisher'
         AND  Time >= 08:00
         AND  Time <= 18:00

Cài đặt theo mô hình XACML rút gọn:
  * Context gồm 4 nhóm thuộc tính: subject / resource / action / environment.
  * Rule gồm effect (ALLOW|DENY) + danh sách điều kiện (attr op value).
  * Kết hợp: DENY-overrides, mặc định DENY (fail-safe default).
  * Mỗi điều kiện được in ra kèm giá trị thực tế để làm trace minh chứng.
"""

from __future__ import annotations

OPERATORS = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">=": lambda a, b: a >= b,
    "<=": lambda a, b: a <= b,
    ">": lambda a, b: a > b,
    "<": lambda a, b: a < b,
    "in": lambda a, b: a in b,
}


class PolicyEngine:
    def __init__(self, rules: list[dict] | None = None):
        self.rules = rules if rules is not None else DEFAULT_POLICY
        self.decisions: list[dict] = []

    # ------------------------------------------------------------------ #
    #  Tiện ích
    # ------------------------------------------------------------------ #
    @staticmethod
    def resolve(context: dict, dotted: str):
        node = context
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return None
            node = node[part]
        return node

    @staticmethod
    def _cmp(actual, op: str, expected) -> bool:
        fn = OPERATORS.get(op)
        if fn is None:
            return False
        try:
            return bool(fn(actual, expected))
        except TypeError:
            return False

    # ------------------------------------------------------------------ #
    #  Đánh giá
    # ------------------------------------------------------------------ #
    def evaluate(self, context: dict, action: str, verbose: bool = True) -> dict:
        subject = context.get("subject", {}).get("name", "?")
        if verbose:
            print(f"[ABAC_ENGINE] Policy Evaluation for subject={subject} "
                  f"action={action} at env.time={context.get('env', {}).get('time')}",
                  flush=True)

        matched_allow = None
        for rule in self.rules:
            if rule.get("action") not in (action, "*"):
                continue
            results = []
            for attr, op, expected in rule["conditions"]:
                actual = self.resolve(context, attr)
                ok = self._cmp(actual, op, expected)
                results.append((attr, op, expected, actual, ok))
                if verbose:
                    mark = "✓" if ok else "✗"
                    print(f"[ABAC_ENGINE]   {mark} {attr} {op} {expected!r}"
                          f"   (actual={actual!r})", flush=True)

            all_ok = all(r[4] for r in results)
            if all_ok and rule["effect"] == "DENY":
                decision = {"decision": "DENY", "rule": rule["id"],
                            "reason": rule.get("reason", "explicit deny rule")}
                self._finish(decision, verbose)
                return decision
            if all_ok and rule["effect"] == "ALLOW" and matched_allow is None:
                matched_allow = {"decision": "ALLOW", "rule": rule["id"],
                                 "reason": rule.get("reason", "all conditions satisfied")}

        decision = matched_allow or {
            "decision": "DENY", "rule": None,
            "reason": "default deny (no ALLOW rule matched - fail-safe default)",
        }
        self._finish(decision, verbose)
        return decision

    def _finish(self, decision: dict, verbose: bool) -> None:
        self.decisions.append(decision)
        if verbose:
            print(f"[ABAC_ENGINE] => {decision['decision']} | rule={decision['rule']} "
                  f"| {decision['reason']}", flush=True)


DEFAULT_POLICY = [
    {
        "id": "DENY-GUEST-PUBLISH",
        "effect": "DENY",
        "action": "PUBLISH",
        "conditions": [("subject.role", "==", "Guest")],
        "reason": "Guest không bao giờ được phát tin (deny-overrides)",
    },
    {
        "id": "PUB-01",
        "effect": "ALLOW",
        "action": "PUBLISH",
        "conditions": [
            ("subject.role", "==", "Publisher"),
            ("env.time", ">=", "08:00"),
            ("env.time", "<=", "18:00"),
        ],
        "reason": "Publisher trong khung giờ 08:00-18:00",
    },
    {
        "id": "PUB-02",
        "effect": "ALLOW",
        "action": "PUBLISH",
        "conditions": [
            ("subject.role", "==", "Auditor"),
            ("env.time", ">=", "08:00"),
            ("env.time", "<=", "18:00"),
            ("subject.mfa", "==", True),
        ],
        "reason": "Auditor đã MFA trong giờ hành chính",
    },
]
