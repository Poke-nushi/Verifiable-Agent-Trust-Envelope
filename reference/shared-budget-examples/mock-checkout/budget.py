"""One trusted budget authority for the local conditional-checkout experiment."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from authority import AUDIENCE, POLICY as SHOP_POLICY, PRINCIPAL, b


# This policy identity also appears on each native admission receipt.
PURCHASE_POLICY = {**SHOP_POLICY, "policy_id": "usd-per-order-no-budget-guarantee",
                   "policy_ref": "urn:example:mock-shop:usd-per-order-no-budget-guarantee",
                   "max_amount": {"currency": "USD", "value": "25.00"}}

POLICY = {"authority": "urn:example:trial:budget-office", "mandate": "mandate-shared-budget-example",
          "principal": PRINCIPAL, "merchant": AUDIENCE, "period_utc": "2026-11",
          "currency": "USD", "minor_units_per_major": 100, "limit_minor": 2500,
          "admission_reserves_budget": False, "reserve_at": "merchant_dispatch"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def cents(money):
    b.money(money)
    minor = b.amount(money["value"]) * POLICY["minor_units_per_major"]
    require(money["currency"] == POLICY["currency"] and minor == int(minor),
            "unsupported currency or precision")
    return int(minor)


def ref(value):
    return b.reference(b.encode(value))


class Ledger:
    """Only this local authority writes the database. Each call opens its own connection."""

    def __init__(self, path):
        self.path = Path(path).resolve()

    @classmethod
    def create(cls, path):
        ledger = cls(path)
        ledger.path.touch(mode=0o600, exist_ok=False)
        with closing(ledger.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE policy (id INTEGER PRIMARY KEY CHECK(id=1), document BLOB NOT NULL)")
            db.execute("""CREATE TABLE reservations (
                order_id TEXT PRIMARY KEY NOT NULL, binding BLOB NOT NULL,
                minor INTEGER NOT NULL CHECK(typeof(minor)='integer' AND minor>0),
                state TEXT NOT NULL CHECK(state IN ('held','committed','released')),
                basis BLOB, CHECK((state='held') = (basis IS NULL)))""")
            db.execute("INSERT INTO policy VALUES (1,?)", (b.encode(POLICY),))
        return ledger

    def connect(self):
        # Missing authority storage must never turn into a fresh budget.
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        db.row_factory = sqlite3.Row
        return db

    @contextmanager
    def transaction(self, *, write):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            policy = db.execute("SELECT document FROM policy WHERE id=1").fetchone()
            require(policy and policy[0] == b.encode(POLICY), "budget policy unavailable or changed")
            yield db

    @staticmethod
    def _existing(db, binding):
        row = db.execute("SELECT binding,state FROM reservations WHERE order_id=?", (binding["order_id"],)).fetchone()
        if row is None:
            return None
        require(row["binding"] == b.encode(binding), "order already bound to different terms")
        return row["state"], b.decode(row["binding"])

    def lookup(self, binding):
        """Read an existing reservation for this exact purchase without claiming any budget."""
        with self.transaction(write=False) as db:
            return self._existing(db, binding)

    def reserve(self, binding, now):
        minor = binding["amount_minor"]
        require(binding["policy_ref"] == ref(POLICY) and binding["currency"] == POLICY["currency"]
                and type(minor) is int and 0 < minor <= POLICY["limit_minor"], "outside the selected budget")
        with self.transaction(write=True) as db:
            existing = self._existing(db, binding)
            if existing is not None:
                return existing
            require(now.utcoffset() is not None and now.utcoffset().total_seconds() == 0
                    and now.strftime("%Y-%m") == POLICY["period_utc"], "outside the budget period")
            used = db.execute("SELECT coalesce(sum(minor),0) FROM reservations WHERE state!='released'").fetchone()[0]
            if used + minor > POLICY["limit_minor"]:
                return "insufficient", None
            raw = b.encode(binding)
            db.execute("INSERT INTO reservations VALUES (?,?,?,'held',NULL)", (binding["order_id"], raw, minor))
            return "new", b.decode(raw)

    def resolve(self, binding, state, evidence):
        require(state in ("committed", "released"), "invalid resolution")
        basis = b.encode(ref(evidence))
        with self.transaction(write=True) as db:
            row = db.execute("SELECT * FROM reservations WHERE order_id=?", (binding["order_id"],)).fetchone()
            require(row and row["binding"] == b.encode(binding), "no reservation for the selected purchase")
            if row["state"] == "held":
                db.execute("UPDATE reservations SET state=?,basis=? WHERE order_id=?",
                           (state, basis, binding["order_id"]))
            else:
                require(row["state"] == state and row["basis"] == basis, "conflicting final result")

    def snapshot(self):
        with self.transaction(write=False) as db:
            rows = list(db.execute("SELECT * FROM reservations ORDER BY order_id"))
        entries = [{"binding": b.decode(r["binding"]), "state": r["state"],
                    "basis": b.decode(r["basis"]) if r["basis"] else None} for r in rows]
        held = sum(r["minor"] for r in rows if r["state"] == "held")
        committed = sum(r["minor"] for r in rows if r["state"] == "committed")
        return {"held": held, "committed": committed, "available": POLICY["limit_minor"] - held - committed,
                "reservations": entries}
