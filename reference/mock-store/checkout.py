"""Loopback-only browser and JSON entry points for the synthetic buyer."""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from html import escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import secrets
from threading import Thread
from urllib.parse import parse_qs

from authority import PRINCIPAL, SECOND, b

CARTS = {"pending": "店舗確認の注文", "A": "注文 A", "B": "注文 B", "changed": "価格改定の注文"}
MESSAGES = {"approval_required": "店舗に確認を依頼しました。承認後にもう一度お試しください。", "created": "注文を確定しました。",
            "already_recorded": "この注文はすでに確定しています。", "terms_changed": "注文条件が変わりました。以前の承認では確定できません。",
            "not_authorized": "注文を確定する権限を確認できませんでした。", "unavailable": "注文が見つかりません。",
            "merchant_declined": "店舗がこの注文をお断りしました。",
            "reconcile_before_retry": "店舗の記録を確認する必要があります。再注文はお待ちください。"}

STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f6f5f1;color:#232c28;font:16px/1.55 system-ui,sans-serif}
main{max-width:39rem;margin:3rem auto;padding:0 1rem}h1{font-size:2rem;line-height:1.2;margin:0 0 .75rem}
ul{padding:0;margin:1.5rem 0;list-style:none}li,.notice{background:white;border:1px solid #d7ddd7;border-radius:.5rem;padding:1rem;margin:.65rem 0}
li{display:flex;gap:1rem;align-items:center;justify-content:space-between;flex-wrap:wrap}small{display:block;color:#48574f}
button{background:#19523c;color:white;border:0;border-radius:.3rem;padding:.7rem 1rem;font:inherit;cursor:pointer}button:focus-visible{outline:3px solid #cf8615}
"""


def page(store, csrf, result=None, *, principal=PRINCIPAL, read_only=False, submitted_cart=None):
    notice = ""
    if result:
        status = result["status"]
        detail = result.get("order") or result.get("operation", {}).get("terms", {})
        label = CARTS.get(detail.get("order_id") or submitted_cart, "")
        prefix = label + "　" if label else ""
        notice = f'<p role="status" class="notice" data-status="{status}">{prefix}{MESSAGES[status]}</p>'
    cards = []
    authorized_rows = store.checkout_rows(principal)
    for cart, label in CARTS.items():
        row = authorized_rows.get(cart)
        if row is None:
            continue
        sku, amount = row["sku"], row["yen"]
        if row["record"] is not None:
            committed = b.decode(row["record"])
            sku, amount = committed["sku"], int(committed["amount"]["value"])
            action = '<span>確定済み</span>'
        elif row["declined"]:
            action = '<span>店舗が受付をお断りしました</span>'
        elif read_only:
            action = '<span>照会のみ</span>'
        elif row["offer"] is not None and b.decode(row["offer"])["revision"] != str(row["revision"]):
            action = '<span>条件変更・再承認が必要</span>'
        else:
            button = "店舗に確認を依頼" if row["offer"] is None else "注文を確定"
            action = (f'<form method="post" action="/checkout"><input type="hidden" name="cart" value="{cart}">'
                      f'<input type="hidden" name="csrf" value="{csrf}"><button>{button}</button></form>')
        product = "ノートセット" if sku == "notebook-set" else escape(sku)
        cards.append(f'<li><div><strong>{label}</strong><small>{product} · {amount:,} 円</small></div>{action}</li>')
    return ('<!doctype html><html lang="ja"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>模擬店舗の注文確認</title><style>{STYLE}</style><main><h1>注文の確認</h1>'
            '<p>模擬店舗のテスト購入者としてログイン中です。実際の請求や発送はありません。</p>'
            f'{notice}<ul>{"".join(cards)}</ul></main></html>').encode()


@dataclass(frozen=True)
class Session:
    principal: str
    read_only: bool = False
    token: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)
    csrf: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, status, raw, kind="application/json", *, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        if cookie:
            self.send_header("Set-Cookie", f"mock_session={cookie.token}; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        self.wfile.write(raw)

    def valid_host(self):
        return self.headers.get("Host") == self.server.address

    def session(self):
        cookie = SimpleCookie()
        cookie.load(self.headers.get("Cookie", ""))
        token = cookie.get("mock_session")
        return self.server.sessions.get(token.value) if token else None

    def do_GET(self):
        if not self.valid_host():
            return self.send_error(404)
        session = self.session()
        if self.path == "/":
            # Only the original single-buyer demonstration auto-issues a fixture login.
            active = session or self.server.demo_session
            if active is None:
                return self.send_error(401)
            return self.send(200, page(self.server.store, active.csrf, principal=active.principal, read_only=active.read_only),
                             "text/html; charset=utf-8", cookie=None if session else active)
        if self.path.startswith("/api/orders/"):
            cart = self.path.removeprefix("/api/orders/")
            execution_view = False
        elif self.path.startswith("/api/order-executions/"):
            cart = self.path.removeprefix("/api/order-executions/")
            execution_view = True
        else:
            return self.send_error(404)
        if session is None:
            return self.send_error(401)
        if self.server.store.cart_owner(cart) != session.principal:
            return self.send(404, b.encode({"status": "unavailable"}))
        if execution_view:
            view = self.server.store.observed_execution(cart)
        else:
            order = self.server.store.order(cart)
            view = {"order": order} if order is not None else None
        if view is None:
            return self.send(202, b.encode({"status": "no_record_at_read"}))
        self.send(200, b.encode({"status": "recorded", **view}))

    def do_POST(self):
        if not self.valid_host() or self.path not in ("/checkout", "/api/checkout"):
            return self.send_error(404)
        session = self.session()
        if session is None:
            return self.send_error(401)
        if session.read_only:
            return self.send(403, b.encode({"status": "read_only_session"}))
        origin = self.headers.get("Origin")
        if origin is not None and origin != "http://" + self.server.address:
            return self.send_error(403)
        form = self.path == "/checkout"
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096:
                raise ValueError("invalid length")
            media_type = self.headers.get_content_type()
            expected = "application/x-www-form-urlencoded" if form else "application/json"
            if media_type != expected:
                return self.send_error(415)
            raw = self.rfile.read(length)
            if form:
                fields = parse_qs(raw.decode("utf-8"), strict_parsing=True)
                if set(fields) != {"cart", "csrf"} or any(len(v) != 1 for v in fields.values()):
                    raise ValueError("unexpected form")
                cart, csrf = fields["cart"][0], fields["csrf"][0]
            else:
                fields = b.decode(raw)
                if type(fields) is not dict or set(fields) != {"cart"}:
                    raise ValueError("unexpected JSON")
                cart, csrf = fields["cart"], self.headers.get("X-Shop-CSRF")
            if not isinstance(cart, str) or not cart or len(cart) > 128:
                raise ValueError("invalid cart")
            if csrf != session.csrf:
                return self.send_error(403)
        except ValueError:
            return self.send_error(400)
        code, result = self.server.store.confirm(cart, principal=session.principal)
        if form:
            self.send(code, page(self.server.store, session.csrf, result, principal=session.principal, submitted_cart=cart),
                      "text/html; charset=utf-8")
        else:
            self.send(code, b.encode(result))


@contextmanager
def listeners(store, *, sessions=None, handler=Handler):
    demo = Session(PRINCIPAL) if sessions is None else None
    credentials = {s.token: s for s in ((demo,) if demo else sessions)}
    with ExitStack() as stack:
        urls = {}
        for label in ("listener-1", "listener-2"):
            server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            stack.callback(server.server_close)
            server.address = f"127.0.0.1:{server.server_port}"
            server.sessions, server.demo_session, server.store = credentials, demo, store
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            urls[label] = "http://" + server.address
        yield urls


def approved_statement(offer, *, approved_at=SECOND - 1):
    return {"operation_id": offer["operation_id"], "revision": offer["revision"], "approver": "agent",
            "approved_at": approved_at, "reference": "approval-" + offer["terms"]["order_id"]}


def prepare(store):
    for cart in CARTS:
        store.add_cart(cart)
        if cart != "pending":
            store.provision_approval(cart, approved_statement(store.offer(cart)))
    store.revise("changed", yen=6000)
