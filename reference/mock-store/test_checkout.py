"""Checkout behavior visible to a buyer or the local operator."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from checkout import approved_statement, page
from run_trial import operator_console
from store import Store


class CheckoutTests(unittest.TestCase):
    def test_completed_cart_displays_committed_price_after_revision(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "merchant")
            store.add_cart("A", sku="替え芯 <青>")
            store.provision_approval("A", approved_statement(store.offer("A")))
            first_status, first = store.confirm("A")
            store.revise("A", yen=6000, sku="replacement")
            retry_status, retry = store.confirm("A")
            self.assertEqual((first_status, retry_status), (201, 200))
            self.assertEqual(retry["order"], first["order"])
            self.assertEqual(store.order_ids(), ["A"])
            html = page(store, "fixture-token").decode()
            self.assertIn("5,000 円", html)
            self.assertNotIn("6,000 円", html)
            self.assertIn("替え芯 &lt;青&gt;", html)
            self.assertNotIn("replacement", html)

    def test_unapproved_and_superseded_offers_show_the_available_action(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "merchant")
            store.add_cart("A")
            self.assertIn("<button>店舗に確認を依頼</button>", page(store, "fixture-token").decode())
            store.provision_approval("A", approved_statement(store.offer("A")))
            self.assertIn("<button>注文を確定</button>", page(store, "fixture-token").decode())
            store.revise("A", yen=5000, sku="替え芯 <赤>")
            html = page(store, "fixture-token").decode()
            self.assertIn("替え芯 &lt;赤&gt;", html)
            self.assertIn("条件変更・再承認が必要", html)
            self.assertNotIn("<button>", html)

    def test_operator_can_continue_after_the_offer_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "merchant")
            store.add_cart("pending")
            self.assertEqual(store.confirm("pending")[0], 403)

            def inputs():
                yield "pending"
                store.revise("pending", yen=4500)
                yield "yes"
                self.assertIsNone(store.approval("pending"))
                self.assertEqual(store.confirm("pending")[0], 403)
                yield "pending"
                yield "yes"
                raise EOFError

            log = StringIO()
            with patch("builtins.input", side_effect=inputs()), redirect_stdout(log):
                operator_console(store)
            self.assertIn("条件または承認状態が変わりました", log.getvalue())
            self.assertIn("承認を記録しました", log.getvalue())
            self.assertEqual(store.confirm("pending")[1]["order"]["amount"]["value"], "4500")
