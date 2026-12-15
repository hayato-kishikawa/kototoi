"""層3 — 開示ポリシー（持ち主が事前に決める）。

config/policies.json に「送信者（持ち主）× 宛先 × カテゴリ」→ ルールを保存する。
ルール:
  auto    … 将来の緩和用（パイロット中は approve と同じ扱い。自動送信の経路は実装していない）
  approve … 持ち主がそのカテゴリの送信を承認済み（v61。範囲内の定型的な返信は事後報告でよい・新しい約束や範囲外は都度承認。
            エージェントの振る舞いの規定で、サーバーの扱いは deny 以外として2段階で送れる、のまま）
  deny    … 送信禁止（下書きの作成時点でサーバーが拒否）

ポリシーは持ち主がファイルを編集して変更する。エージェント（MCP トークン）からは読み取りのみ。
ファイルの更新時刻を見て自動で再読み込みする。
"""

from __future__ import annotations

import copy
import json
import os
import threading
from datetime import UTC
from pathlib import Path
from typing import Literal

from .config import PROJECT_ROOT
from .guardrails import ALL_CATEGORIES

DEFAULT_POLICIES_PATH = PROJECT_ROOT / "config" / "policies.json"
Rule = Literal["auto", "approve", "deny"]
RULES = ("auto", "approve", "deny")

# 職場の先輩など「厳しめ」の初期値: 詳細・理由も送信禁止
STRICT = {
    "general": "approve",
    "availability": "auto",
    "travel": "approve",
    "schedule_detail": "deny",
    "address": "deny",
    "money": "deny",
    "health": "deny",
    "third_party": "deny",
}
# 近しい相手（hayato ⇄ alice）の初期値: 詳細・理由は都度承認。住所・お金・健康・他人の情報は初期値では禁止
LENIENT = {**STRICT, "schedule_detail": "approve"}


BUILTIN_FALLBACK = {"general": "approve"}


def default_policies() -> dict:
    return {
        "_comment": "auto=将来の自動化用(パイロット中は approve 扱い) / approve=持ち主が承認済み(範囲内の定型的な返信は事後報告・それ以外は都度承認) / deny=送信禁止。"
        "users に無いメンバー（招待で後から加わった人）には default_owner が適用される。"
        "recipients に無い宛先は各自の default が適用される。未知カテゴリは deny。",
        "pilot_mode": True,
        # v7: メンバーは招待の交換時に作られる（user_id はサーバー採番）ので、個別設定が無い人の既定を持つ
        "default_owner": dict(STRICT),
        "users": {"hayato": {"default": dict(STRICT), "recipients": {}}},
    }


def write_default(path: Path = DEFAULT_POLICIES_PATH, force: bool = False) -> bool:
    if path.exists() and not force:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(default_policies(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return True


class PolicyError(ValueError):
    pass


def _validate(data: dict) -> dict:
    if not isinstance(data.get("users"), dict):
        raise PolicyError("policies.json: users がありません")
    owners = list(data["users"].items()) + (
        [("default_owner", {"default": data["default_owner"]})] if isinstance(data.get("default_owner"), dict) else []
    )
    for owner, conf in owners:
        tables = [conf.get("default", {})] + list(conf.get("recipients", {}).values())
        for t in tables:
            for cat, rule in t.items():
                if cat not in ALL_CATEGORIES:
                    raise PolicyError(f"policies.json: {owner} に未知のカテゴリ {cat}")
                if rule not in RULES:
                    raise PolicyError(f"policies.json: {owner}/{cat} のルール {rule} は不正（{RULES}）")
    return data


class PolicyStore:
    """開示ポリシーの参照。

    v8: 正本は DB（member_policies。メンバー本人が set_policy で設定する）。policies.json は
      - pilot_mode（運営者が持つ）
      - default_owner（新メンバー用の初期値テンプレート。招待の交換時に本人の default として DB にコピーする）
      - users 節（初回起動時に一度だけ DB へ移行。以後のファイル編集は効かない）
    として使う。store を渡さない場合は v7 までと同じくファイルだけで判定する（単体の互換用）。
    """

    def __init__(self, path: Path = DEFAULT_POLICIES_PATH, store=None):
        self.path = Path(path)
        write_default(self.path)
        self._lock = threading.Lock()
        self._mtime: float | None = None
        self._data: dict = {}
        self.store = store
        self._load()

    def _load(self) -> None:
        mtime = self.path.stat().st_mtime_ns
        if mtime == self._mtime:
            return
        data = _validate(json.loads(self.path.read_text(encoding="utf-8")))
        self._data, self._mtime = data, mtime

    def _current(self) -> dict:
        with self._lock:
            self._load()
            return self._data

    @property
    def pilot_mode(self) -> bool:
        return bool(self._current().get("pilot_mode", True))

    def template_default(self) -> dict[str, str]:
        """新メンバーの初期値（default_owner。無ければ組み込みの厳しめの値）。"""
        t = self._current().get("default_owner") or dict(STRICT)
        return {c: t.get(c, BUILTIN_FALLBACK.get(c, "deny")) for c in ALL_CATEGORIES}

    def seed_from_file(self) -> int:
        """policies.json の users 節を一度だけ DB に移す（v8 移行）。戻り値は書き込んだ行数。"""
        if self.store is None or self.store.meta_get("policies_seeded"):
            return 0
        n = 0
        for owner, conf in self._current().get("users", {}).items():
            if not self.store.user_exists(owner):
                continue
            table = {"*": dict(conf.get("default", {}))}
            for rcpt, cats in (conf.get("recipients") or {}).items():
                table[rcpt] = dict(cats)
            n += self.store.seed_policies(owner, table, actor="migration:policies.json")
        from datetime import datetime

        self.store.meta_set("policies_seeded", datetime.now(UTC).isoformat(timespec="seconds"))
        return n

    def seed_member(self, owner: str) -> int:
        """招待で加わったメンバーに、テンプレート（default_owner）を本人の default として書き込む。"""
        if self.store is None:
            return 0
        return self.store.seed_policies(owner, {"*": self.template_default()}, actor="template:default_owner")

    def _file_rule(self, owner: str, recipient: str, category: str) -> str:
        data = self._current()
        conf = None if self.store is not None else data["users"].get(owner)
        if conf is None:
            conf = {"default": data.get("default_owner") or dict(STRICT)}
        table = conf.get("recipients", {}).get(recipient) or conf.get("default", {})
        fallback = BUILTIN_FALLBACK.get(category, "deny")
        return table.get(category, conf.get("default", {}).get(category, fallback))

    def lookup(self, owner: str, recipient: str, category: str) -> tuple[Rule, str]:
        """(rule, source)。source: recipient=本人の相手別設定 / default=本人の default / template=初期値テンプレート /
        same_owner=紐付けた自分のアカウント宛て（Spec 1.3.0。全カテゴリ approve。保存してある設定は書き換えずに上から重ねるので、
        解除するとその設定がそのまま効く）"""
        if category not in ALL_CATEGORIES:
            return "deny", "unknown_category"
        if self.store is not None and recipient != "*" and self.store.same_owner(owner, recipient):
            return "approve", "same_owner"
        if self.store is not None:
            rows = self.store.policy_rows(owner)
            r = rows.get(recipient, {}).get(category) if recipient != "*" else None
            if r in RULES:
                return r, "recipient"
            r = rows.get("*", {}).get(category)
            if r in RULES:
                return r, "default"
        r = self._file_rule(owner, recipient, category)
        return (r if r in RULES else "deny"), "template"

    def rule(self, owner: str, recipient: str, category: str) -> Rule:
        return self.lookup(owner, recipient, category)[0]

    def effective(self, owner: str, recipient: str, category: str) -> Rule:
        """実際の扱い。パイロット中（および自動送信未実装の現状）は auto も approve になる。"""
        rule = self.rule(owner, recipient, category)
        return "approve" if rule == "auto" else rule

    def view_for(self, owner: str, recipients: list[str], lang: str = "ja") -> dict:
        """v79: lang="en"（掲載パス）は note を英語にする（キー・値は言語によらず同じ）。"""
        data = self._current()
        table = {}
        for r in recipients:
            row = {}
            for c in ALL_CATEGORIES:
                rule, src = self.lookup(owner, r, c)
                row[c] = {"rule": rule, "effective": "approve" if rule == "auto" else rule, "source": src}
            table[r] = row
        default = {}
        for c in ALL_CATEGORIES:
            rule, src = self.lookup(owner, "*", c)
            default[c] = {"rule": rule, "effective": "approve" if rule == "auto" else rule, "source": src}
        return {
            "owner": owner,
            "pilot_mode": bool(data.get("pilot_mode", True)),
            "note": (
                "effective is the rule actually applied. During the pilot, auto is treated as approve (approve = sending that "
                "category is allowed, by default or by the owner). deny means sending is forbidden. "
                "source: recipient = your per-person setting / default = your default / template = the initial template / "
                "same_owner = another account of yours linked as the same owner (every category passes; unlinking restores the stored setting). "
                "Changes are made with set_policy (your own policy only)."
                if lang == "en"
                else "effective が実際の扱い。パイロット中は auto も approve 扱い（approve＝持ち主がそのカテゴリの送信を承認済み）。deny は送信禁止。"
                "source: recipient=あなたの相手別設定 / default=あなたの既定 / template=初期値テンプレート / "
                "same_owner=紐付けたあなた自身のアカウント宛て（全カテゴリ素通し。解除すると元の設定に戻る）。"
                "変更は set_policy（あなた自身のポリシーだけ）で行う。"
            ),
            "default": default,
            "by_recipient": copy.deepcopy(table),
        }
