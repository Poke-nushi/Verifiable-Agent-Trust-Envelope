"""Narrow receiver controls for missing views, semantic fields, and selected commitments."""
from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import order_review as r


class OrderReviewTests(unittest.TestCase):
    def setUp(self):
        self.offer = {'operation_id': 'purchase-A', 'revision': '1', 'expires_at': '2026-11-27T09:01:00Z',
                      'terms': {'order_id': 'A', 'sku': 'notebook', 'amount': {'currency': 'JPY', 'value': '5000'}}}
        self.approval = {'operation_id': 'purchase-A', 'revision': '1', 'approver': 'agent'}
        self.operation = r.authority.purchase(self.offer)
        self.order = {'order_id': 'A', 'operation_id': 'purchase-A', 'sku': 'notebook', 'revision': '1',
                      'tool': self.operation['payload']['tool'], 'amount': self.offer['terms']['amount'],
                      'recorded_at': '2026-11-27T09:00:01Z'}
        request = {'request_id': r.request_id(self.offer, self.approval), 'principal': 'buyer', 'transaction_id': 'purchase-A'}
        self.request_raw = r.b.encode(request)
        self.choice = {'order_id': 'A', 'operation_id': 'purchase-A', 'principal': 'buyer', 'source': 'store/read',
                       'reason': 'Selected before checkout.', 'request_ref': r.b.reference(self.request_raw),
                       'offer': self.offer, 'approval': self.approval, 'record_contract': r.ORDER_VIEW}

    def post(self, order):
        return r.b.encode({'result': {'outcome': 'success', 'output_hash': r.b.object_hash(order),
            'side_effects': [{'type': r.b.ACTION, 'tool': order['tool'], 'amount': order['amount']}],
            'policy_violations': []}})

    def check_view(self, raw, post=None, *, received_at=r.T3, allowance=0):
        return r.order_checks(raw, self.post(self.order) if post is None else post,
                              self.operation, self.offer, received_at=received_at if raw is not None else None,
                              max_store_clock_lead_seconds=allowance)

    def test_report_agrees_but_selected_fields_do_not(self):
        replacements = {'order_id': 'B', 'operation_id': 'purchase-B', 'tool': 'other.checkout',
                        'amount': {'currency': 'JPY', 'value': '4000'}, 'sku': 'other-item', 'revision': '2'}
        for name, value in replacements.items():
            with self.subTest(field=name):
                order = deepcopy(self.order)
                order[name] = value
                got = self.check_view(r.b.encode({'status': 'recorded', 'order': order}), self.post(order))
                self.assertEqual(got['readback_status'], 'recorded')
                self.assertEqual(got['report_readback'], dict.fromkeys(got['report_readback'], 'matched'))
                self.assertEqual(got['selected_terms'], {k: 'mismatch' if k == name else 'matched' for k in replacements})

    def test_missing_unknown_and_malformed_are_not_matches(self):
        variants = [(None, 'missing'), (b'{"future_view":{}}', 'unsupported'),
                    (b'{"status":"no_record_at_read"}', 'not_recorded'),
                    (b'{"status":"pending","order":null}', 'unsupported'),
                    (b'{"status":false,"order":null}', 'malformed'),
                    (b'{}', 'malformed'), (b'{"status":"recorded","order":{}}', 'malformed'),
                    (b'{"status":"recorded","status":"recorded"}', 'malformed'),
                    (b'[' * 100, 'malformed')]
        for raw, status in variants:
            with self.subTest(status=status, raw=raw):
                got = self.check_view(raw)
                self.assertEqual(got['readback_status'], status)
                self.assertEqual(set(got['selected_terms'].values()), {'not_assessed'})
                self.assertEqual(set(got['report_readback'].values()), {'not_assessed'})
                self.assertEqual(got['order_timing']['status'], 'not_assessed')
                self.assertIsNone(got['order_timing']['recorded_at'])
                self.assertEqual(got['order_timing']['received_at'], None if raw is None else r.T3)

    def test_store_time_against_own_arrival(self):
        arrival = '2026-11-27T09:03:00Z'
        for recorded, allowance, status in (
                ('2026-11-27T09:00:01Z', 0, 'no_conflict'),  # Delayed delivery after offer expiry.
                ('2026-11-27T18:03:00+09:00', 0, 'no_conflict'),
                ('2026-11-27T09:03:00.000001Z', 0, 'conflict'),
                ('2026-11-27T09:03:15Z', 15, 'no_conflict'),
                ('2026-11-27T09:03:15.000001Z', 15, 'conflict'),
                ('2026-11-27T09:04:00Z', None, 'not_assessed')):
            with self.subTest(recorded=recorded, allowance=allowance):
                order = {**self.order, 'recorded_at': recorded}
                got = self.check_view(r.b.encode({'status': 'recorded', 'order': order}), self.post(order),
                                      received_at=arrival, allowance=allowance)
                self.assertEqual(got['order_timing'], {'status': status, 'recorded_at': recorded,
                    'received_at': arrival, 'max_store_clock_lead_seconds': allowance})
                self.assertEqual(set(got['selected_terms'].values()), {'matched'})
                self.assertEqual(set(got['report_readback'].values()), {'matched'})

    def test_receiver_selects_nonnegative_whole_seconds_or_omits_time_check(self):
        original = r.b.encode(self.operation)
        r.selected_purchase(self.choice, self.request_raw, original)
        for value in (0, 15):
            r.selected_purchase({**self.choice, 'max_store_clock_lead_seconds': value}, self.request_raw, original)
        for value in (-1, 1.5, '5', None, True):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, 'INVALID_STORE_CLOCK_LEAD'):
                r.selected_purchase({**self.choice, 'max_store_clock_lead_seconds': value},
                                    self.request_raw, original)

    def test_missing_one_current_order_field_is_malformed(self):
        for key in self.order:
            order = deepcopy(self.order)
            del order[key]
            got = self.check_view(r.b.encode({'status': 'recorded', 'order': order}))
            self.assertEqual(got['readback_status'], 'malformed')
            self.assertNotIn('matched', got['selected_terms'].values())

    def test_malformed_money_is_not_a_recorded_purchase(self):
        for amount in ({'currency': 'JPY', 'value': 'unknown'}, {'currency': '', 'value': '5000'}):
            row = {**self.order, 'amount': amount}
            got = self.check_view(r.b.encode({'status': 'recorded', 'order': row}), self.post(row))
            self.assertEqual(got['readback_status'], 'malformed')
            self.assertEqual(set(got['report_readback'].values()), {'not_assessed'})

    def test_selection_offer_and_approval_are_committed(self):
        operation = r.b.encode(self.operation)
        r.selected_purchase(self.choice, self.request_raw, operation)
        for key in ('offer', 'approval'):
            choice = deepcopy(self.choice)
            choice[key]['revision'] = '2'
            with self.assertRaisesRegex(ValueError, 'SELECTION_TERMS_COMMITMENT'):
                r.selected_purchase(choice, self.request_raw, operation)

    def test_allow_receipt_must_bind_the_bytes_used_in_both_roles(self):
        original = r.b.encode(self.operation)
        refs = {'admission_request_ref': self.choice['request_ref'],
                'original_ref': r.b.reference(original), 'effective_ref': r.b.reference(original)}
        admitted = r.b.encode({'request_binding': refs})
        other = deepcopy(self.operation)
        other['payload']['amount']['value'] = '4000'
        altered = r.b.encode(other)
        for role, before, after in [('effective_ref', original, altered), ('original_ref', altered, original)]:
            with self.subTest(role=role), self.assertRaisesRegex(ValueError, 'ADMISSION_INPUT_ROLE_MISMATCH: ' + role):
                r.check_admission_inputs(admitted, self.choice, self.request_raw, before, after)

    def test_selection_role_collision_is_rejected(self):
        choice = deepcopy(self.choice)
        choice['source'] = 'reports'
        with self.assertRaisesRegex(ValueError, 'SELECTION_ROLE_COLLISION'):
            r.selected_purchase(choice, self.request_raw, r.b.encode(self.operation))

    def test_unrecognized_binding_profile_is_unassessed(self):
        folder = r.ROOT / 'reference/request-binding/receiver-selection/deliveries/A'
        selected, original, effective, admitted = [
            (folder / name).read_bytes() for name in ('admission-request.json', 'original.json',
                                                      'effective.json', 'admission-receipt.json')]
        choice = {'request_ref': r.b.reference(selected)}
        self.assertEqual(r.check_admission_inputs(admitted, choice, selected, original, effective),
                         {'admission_binding': 'matched', 'decision_allows_immediate_execution': True})
        receipt = r.b.decode(admitted)
        receipt['request_binding']['contract'] = 'unrecognized-contract'
        self.assertEqual(r.check_admission_inputs(r.b.encode(receipt), choice, selected, original, effective),
                         {'admission_binding': 'not_assessed', 'decision_allows_immediate_execution': None})

    def test_matched_denial_does_not_authorize_execution(self):
        folder = r.ROOT / 'reference/request-binding/receiver-selection/deliveries/A'
        request = r.b.decode((folder / 'admission-request.json').read_bytes())
        original = r.b.encode(self.operation)
        request.update(request_id=r.request_id(self.offer, self.approval), transaction_id=self.offer['operation_id'],
                       input_hash=r.b.object_hash(self.operation), target=self.operation['target'],
                       audience=self.operation['target']['audience'], constraints=self.operation['constraints'])
        policy = {'policy_ref': request['evidence_refs'][0]['uri'], 'allowed_actions': ['review.only']}
        request['evidence_refs'][0]['digest'] = r.b.digest(r.b.encode(policy))
        selected = r.b.encode(request)
        verifier = r.b.core.VateVerifier(verifier_id='did:web:shop.example', policy=policy)
        denied = r.b.admit_bound(verifier, selected, original, now=r.b.core.parse_time(request['issued_at']))
        self.assertEqual(r.b.decode(denied.receipt)['decision']['outcome'], 'deny')
        self.assertIsNone(denied.effective)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            shop = root / 'shop'
            (shop / 'A').mkdir(parents=True)
            for name, raw in [('receipt', denied.receipt), ('original', original), ('selected_request', selected)]:
                (shop / 'A' / (name + '.json')).write_bytes(raw)
            retained = root / 'buyer-choice.json'
            retained.write_bytes(r.b.encode({**self.choice, 'request_ref': r.b.reference(selected),
                                             'principal': request['principal']}))
            post = r.file_json(folder / 'post-execution.json')
            rows = r.capture_case(shop, root / 'history', post, b'{"status":"no_record_at_read"}',
                                  selection_path=retained)
            for row in rows:
                self.assertEqual(row['admission_binding'], 'matched')
                self.assertIs(row['decision_allows_immediate_execution'], False)
                self.assertIsNone(row['selected_input_sha256']['effective'])
                self.assertEqual(row['admission_sha256'], r.sha(denied.receipt))
            self.assertEqual([row['post_sha256'] for row in rows], [None, r.sha(r.b.encode(post)), r.sha(r.b.encode(post))])

    def test_missing_malformed_and_matching_reports_on_the_same_order(self):
        raw = r.b.encode({'status': 'recorded', 'order': self.order})
        fields = ('outcome', 'output_hash', 'side_effects', 'policy_violations')
        for post, expected in ((None, 'not_assessed'), (b'null', 'malformed'), (b'[]', 'malformed'),
                               (b'{}', 'malformed'), (b'{', 'malformed'), (self.post(self.order), 'matched')):
            with self.subTest(post=post):
                got = r.order_checks(raw, post, self.operation, self.offer,
                                     received_at=r.T3, max_store_clock_lead_seconds=0)
                self.assertEqual(got['readback_status'], 'recorded')
                self.assertEqual(set(got['selected_terms'].values()), {'matched'})
                self.assertEqual(got['report_readback'], dict.fromkeys(fields, expected))


if __name__ == '__main__':
    unittest.main()
