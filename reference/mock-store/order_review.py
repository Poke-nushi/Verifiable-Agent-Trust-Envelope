"""Capture and replay local order-review histories using Recipient Inbox."""
import argparse
from calendar import timegm
from contextlib import closing
from copy import deepcopy
from datetime import timedelta
import hashlib
from pathlib import Path
import subprocess
import sys
import types

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'reference' / name) for name in ('recipient-inbox', 'mock-store')]
from recipient_inbox import DELIVERY, PLAN, PROCESS_ENV, Engine, Inbox, encoded, raw_ref, read_file
import authority
from authority import b, request_id

ORDER_VIEW = 'mock-store-order-readback-v1'
T0 = b.core.iso(authority.SELECTED_AT)
T1, T2, T3 = ('2026-11-27T09:01:00Z', '2026-11-27T09:02:00Z', '2026-11-27T09:03:00Z')
MAX_BYTES = 2 * 1024 * 1024
_SELF = Path(__file__).read_bytes()
_SELF_SHA = (hashlib.sha256(_SELF).hexdigest() if sys._getframe().f_code ==
             compile(_SELF, sys._getframe().f_code.co_filename, 'exec', dont_inherit=True,
                     optimize=sys.flags.optimize) else None)
del _SELF


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def file_json(path):
    return b.decode(read_file(path, MAX_BYTES))


def reader_sources():
    """Pin source that agrees with loaded code, not merely files on disk."""
    paths = {Path(__file__): _SELF_SHA, Path(b.__file__): b.LOADED_SOURCE_SHA256,
             Path(b.core.__file__): b.core.LOADED_SOURCE_SHA256}
    for path, loaded in paths.items():
        need(loaded is not None and sha(read_file(path, MAX_BYTES)) == loaded,
             'ORDER_READER_SOURCE_CHANGED')
    source = read_file(Path(authority.__file__), MAX_BYTES)
    compiled = compile(source, request_id.__code__.co_filename, 'exec', dont_inherit=True,
                       optimize=sys.flags.optimize)
    for function in (request_id, authority.purchase):
        funcs = [c for c in compiled.co_consts if isinstance(c, types.CodeType) and c.co_name == function.__name__]
        need(len(funcs) == 1 and funcs[0] == function.__code__ and function.__globals__['b'] is b,
             'ORDER_COMMITMENT_READER_CHANGED')
    paths[Path(authority.__file__)] = sha(source)
    return {str(p.resolve().relative_to(ROOT)): digest for p, digest in paths.items()}


def selected_purchase(choice, selected, original, *, policy=authority.POLICY, selected_at=None):
    """Derive the expected purchase terms from the receiver's retained offer."""
    request = b.decode(selected)
    required = {'order_id', 'operation_id', 'principal', 'request_ref', 'source', 'reason',
                'offer', 'approval', 'record_contract'}
    need(set(choice) - {'max_store_clock_lead_seconds', 'selected_at'} == required, 'SELECTION_FIELDS')
    if 'max_store_clock_lead_seconds' in choice:
        lead = choice['max_store_clock_lead_seconds']
        need(type(lead) is int and lead >= 0, 'INVALID_STORE_CLOCK_LEAD')
    need(all(isinstance(choice[k], str) and choice[k] for k in
             ('order_id', 'operation_id', 'principal', 'source', 'reason')), 'SELECTION_IDENTITIES')
    need(choice['source'] != 'reports', 'SELECTION_ROLE_COLLISION')
    need(choice['record_contract'] == ORDER_VIEW, 'UNSUPPORTED_SELECTED_CONTRACT')
    offer, approval = choice['offer'], choice['approval']
    need(isinstance(offer, dict) and isinstance(approval, dict), 'SELECTION_TERMS_SHAPE')
    if 'approved_at' in approval:
        selected_at = choice.get('selected_at', selected_at)
        need(type(approval['approved_at']) is int and isinstance(selected_at, str)
             and approval['approved_at'] <= timegm(b.core.parse_time(selected_at).utctimetuple()),
             'SELECTION_BEFORE_APPROVAL')
    need(request['request_id'] == request_id(offer, approval), 'SELECTION_TERMS_COMMITMENT')
    need(b.reference(selected) == choice['request_ref'] and request['principal'] == choice['principal']
         and request['transaction_id'] == choice['operation_id'], 'SELECTION_REQUEST_IDENTITY')
    need(offer['operation_id'] == approval['operation_id'] == choice['operation_id']
         and offer['revision'] == approval['revision']
         and offer['terms']['order_id'] == choice['order_id'], 'SELECTION_OFFER_IDENTITY')
    expected_purchase = authority.purchase(offer, policy=policy)
    need(b.decode(original) == expected_purchase, 'SELECTED_ORIGINAL_OFFER_MISMATCH')
    return expected_purchase, offer


def check_admission_inputs(admission, choice, selected, original, effective):
    """Bind the bytes consumed in each role, even when an allow receipt reuses one digest."""
    receipt = b.decode(admission)
    need(isinstance(receipt, dict) and isinstance(receipt.get('request_binding'), dict)
         and isinstance(receipt.get('decision', {}), dict), 'ADMISSION_INPUT_FIELDS')
    refs = receipt['request_binding']
    inputs = {'admission_request_ref': selected, 'original_ref': original}
    if receipt.get('decision', {}).get('outcome') != 'deny':
        need(effective is not None, 'ADMISSION_INPUT_ROLE_MISMATCH: effective_ref')
        inputs['effective_ref'] = effective
    artifacts = {}
    for role, data in inputs.items():
        expected = b.reference(data)
        need(refs.get(role) == expected, 'ADMISSION_INPUT_ROLE_MISMATCH: ' + role)
        artifacts[expected['uri']] = data
    assessment = b.assess_request_binding(admission, artifacts, expected_admission_request_ref=choice['request_ref'])
    status = {True: 'matched', False: 'mismatch', None: 'not_assessed'}[assessment['pass']]
    return {'admission_binding': status, 'decision_allows_immediate_execution':
            assessment['decision_allows_immediate_execution'] if assessment['pass'] is True else None}


def order_checks(raw, post, operation, offer, *, received_at, max_store_clock_lead_seconds):
    statement = None
    if post is not None:
        try:
            parsed = b.decode(post)
            # Reserve None for a report that was never delivered.
            statement = parsed if isinstance(parsed, dict) else {}
        except ValueError:
            statement = {}
    return compare_order(raw, statement, operation, offer, received_at=received_at,
                         max_store_clock_lead_seconds=max_store_clock_lead_seconds)


def compare_order(raw, statement, operation, offer, *, received_at, max_store_clock_lead_seconds):
    """Compare the buyer's recorded row with the selected terms and the report's claims."""
    names = ('order_id', 'operation_id', 'tool', 'amount', 'sku', 'revision')
    terms = dict.fromkeys(names, 'not_assessed')
    report = dict.fromkeys(('outcome', 'output_hash', 'side_effects', 'policy_violations'), 'not_assessed')
    timing = {'status': 'not_assessed', 'recorded_at': None, 'received_at': received_at,
              'max_store_clock_lead_seconds': max_store_clock_lead_seconds}
    result = {'readback_status': 'missing', 'selected_terms': terms, 'report_readback': report,
              'order_timing': timing}
    if raw is None:
        return result
    try:
        envelope = b.decode(raw)
        if isinstance(envelope, dict) and set(envelope) == {'future_view'}:
            result['readback_status'] = 'unsupported'
            return result
        if envelope == {'status': 'no_record_at_read'}:
            result['readback_status'] = 'not_recorded'
            return result
        if not isinstance(envelope, dict) or set(envelope) != {'status', 'order'}:
            result['readback_status'] = 'malformed'
            return result
        if envelope['status'] != 'recorded':
            # Only the explicit no_record_at_read reply above records an empty lookup.
            result['readback_status'] = 'unsupported' if isinstance(envelope['status'], str) else 'malformed'
            return result
        order = envelope['order']
        need(isinstance(order, dict) and set(order) == set(names) | {'recorded_at'}, 'ORDER_FIELDS')
        need(all(isinstance(order[k], str) and order[k] for k in names if k != 'amount'), 'ORDER_TEXT_FIELDS')
        b.money(order['amount'])
        recorded = b.core.parse_time(order['recorded_at'])
        expected = {'order_id': operation['payload']['order_id'], 'operation_id': operation['operation_id'],
                    'tool': operation['payload']['tool'], 'amount': operation['payload']['amount'],
                    'sku': offer['terms']['sku'], 'revision': offer['revision']}
        terms.update({k: 'matched' if order[k] == expected[k] else 'mismatch' for k in names})
        result['readback_status'] = 'recorded'
    except (ValueError, KeyError, TypeError, OverflowError):
        result['readback_status'] = 'malformed'
        return result
    timing['recorded_at'] = order['recorded_at']
    if received_at is not None and max_store_clock_lead_seconds is not None:
        lead = recorded - b.core.parse_time(received_at)
        # Compare at the timestamp parser's full precision, including at the allowance boundary.
        lead_us = lead // timedelta(microseconds=1)
        timing['status'] = ('conflict' if lead_us > max_store_clock_lead_seconds * 1_000_000
                            else 'no_conflict')
    if statement is not None:
        try:
            claims = statement['result']
            checks = {'outcome': claims['outcome'] == 'success', 'output_hash': claims['output_hash'] == b.object_hash(order),
                      'side_effects': claims['side_effects'] == [{'type': b.ACTION, 'tool': order['tool'], 'amount': order['amount']}],
                      'policy_violations': claims['policy_violations'] == []}
            report.update({k: 'matched' if value else 'mismatch' for k, value in checks.items()})
        except (ValueError, KeyError, TypeError):
            report.update(dict.fromkeys(report, 'malformed'))
    return result


def project(report, get, selected_raw):
    """Project a verified native report, preserving each separate evidence question."""
    selection = report['selection']
    need(get(selection['selection_basis_ref']) == selected_raw, 'TRUSTED_SELECTION_BYTES_CHANGED')
    choice = b.decode(selected_raw)
    selected_at = selection['review_set_selected_at']
    need(choice.get('selected_at', selected_at) == selected_at, 'SELECTION_TIME_CHANGED')
    review = b.decode(get(selection['review_set_ref']))
    refs = review['population_basis_refs']
    need(len(refs) in (2, 3), 'SELECTED_INPUT_COUNT')
    inputs = [get(ref) for ref in refs]
    for ref, data in zip(refs, inputs):
        need(ref == raw_ref(data), 'SELECTED_INPUT_DIGEST')
    selected, original = inputs[0], inputs[-1]
    effective = inputs[1] if len(inputs) == 3 else None
    expected_purchase, offer = selected_purchase(choice, selected, original, selected_at=selected_at)
    snapshot = b.decode(get(selection['submission_snapshot_ref']))
    collection = b.decode(get(snapshot['collection_basis_ref']))
    need(collection['reader_sources'] == reader_sources(), 'SELECTED_READER_CHANGED')
    need(collection['roles'] == {'receipt_entry': 'reports', 'readback_entry': choice['source'],
                                 'selected_principal': choice['principal']}, 'SELECTED_ROLES_CHANGED')
    entries = {e['entry_id']: e for e in snapshot['entries']}
    need(len(entries) == len(snapshot['entries']) and set(entries) <= {'reports', choice['source']}
         and 'reports' in entries, 'SNAPSHOT_ENTRY_IDENTITY')
    pair = entries['reports']
    need(pair['native_input_kind'] == 'receipt_pair' and pair['source_namespace'] == 'local-store'
         and set(pair['originals']) <= {'admission', 'post'}, 'RECEIPT_ROLE_CHANGED')
    if choice['source'] in entries:
        observed = entries[choice['source']]
        need(observed['native_input_kind'] == 'merchant_record' and observed['source_namespace'] == 'local-store'
             and set(observed['originals']) == {'readback'}, 'READBACK_ROLE_CHANGED')

    def at_cutoff(entry, name):
        record = entries.get(entry, {}).get('originals', {}).get(name)
        if record is None or record['cutoff_membership'] != 'included':
            return None, None
        data = get(record['ref'])
        need(record['ref'] == raw_ref(data), 'SAVED_ORIGINAL_DIGEST')
        return data, record['received_at']

    admission, _ = at_cutoff('reports', 'admission')
    post, _ = at_cutoff('reports', 'post')
    observation, received_at = at_cutoff(choice['source'], 'readback')
    need(admission is not None, 'ADMISSION_MISSING')
    binding = check_admission_inputs(admission, choice, selected, original, effective)
    need(report['review_set_status'] == 'selected_empty' and report['requirements'] == []
         and report['invocation_errors'] is False, 'UNEXPECTED_NATIVE_REVIEW')
    need(len(report['native_calls']) == 1, 'NATIVE_CALL_COUNT')
    call = report['native_calls'][0]
    receipt_entries = [e for e in report['entries'] if e['entry']['entry_id'] == 'reports']
    need(len(receipt_entries) == 1 and call['kind'] == 'receipt'
         and receipt_entries[0]['native_result_refs'] == [call['call_id']], 'NATIVE_CALL_ROLE')
    need(receipt_entries[0]['entry'] == pair, 'NATIVE_ENTRY_CHANGED')
    for name, data in (('admission', admission), ('post', post)):
        identity = call['result']['inputs'][name]
        need(identity['supplied'] is (data is not None) and
             identity['raw_sha256'] == (sha(data) if data is not None else None), 'NATIVE_INPUT_IDENTITY')
    native = call['result']['native_result']
    checks = order_checks(observation, post, expected_purchase, offer, received_at=received_at,
                          max_store_clock_lead_seconds=choice.get('max_store_clock_lead_seconds'))
    return {'cutoff': selection['assessment_cutoff'], 'selected_order': choice['order_id'],
            'source': choice['source'], 'selection_sha256': sha(selected_raw),
            'selected_input_sha256': {name: sha(data) if data is not None else None for name, data in
                                     (('request', selected), ('effective', effective), ('original', original))},
            **binding, 'admission_sha256': sha(admission), 'post_sha256': sha(post) if post is not None else None,
            'receipt_linkage': native['record_linkage'], 'receipt_input_issues': native['input_issues'],
            'readback_sha256': sha(observation) if observation is not None else None, **checks}


def capture_case(shop, output, post, observation, *, readback_received_at=T3, selection_path=None):
    output.mkdir()
    selection_path = shop / 'selection.json' if selection_path is None else selection_path
    selected_raw = read_file(selection_path, MAX_BYTES)
    choice = b.decode(selected_raw)
    with closing(Inbox(output / 'inbox.sqlite3', Engine(ROOT), create=True)) as box:
        selection_ref = box.put(selected_raw)
        basis = box.put(encoded({'reader_sources': reader_sources(), 'roles': {
            'receipt_entry': 'reports', 'readback_entry': choice['source'], 'selected_principal': choice['principal']},
            'scope': 'Local synthetic receipt deliveries and observer readback; no live store evidence.'}))
        input_names = ['selected_request', 'original']
        if (shop / 'A/effective.json').exists():
            input_names.insert(1, 'effective')
        plan = {'document_type': PLAN, 'version': 1, 'receiver_id': 'local-buyer',
                'review_set_selected_at': choice.get('selected_at', T0),
                'assessment_cutoff': T1, 'assessment_time': T1, 'inventory_state': 'partial',
                'selection_basis_ref': selection_ref, 'collection_basis_ref': basis, 'revision_basis_ref': None,
                'native_policy_refs': {'s3': None, 'signature': None},
                'review_set': {'document_type': 'receiver_review_set_design', 'design_revision': 2,
                    'review_set_id': 'shared-exit-purchase', 'revision': 1, 'namespace': 'local-store',
                    'population_basis_refs': [box.put(read_file(shop / 'A' / (name + '.json'), MAX_BYTES))
                                              for name in input_names],
                    'collection_scope': 'receiver_selected_set_only', 'requirements': []}}
        def receive(event, entry, kind, name, data, time):
            box.receive(encoded({'document_type': DELIVERY, 'version': 1, 'event_id': event, 'entry_id': entry,
                'source_namespace': 'local-store', 'native_input_kind': kind, 'received_at': time,
                'receipt_basis_ref': basis, 'originals': {name: box.put(data)}}))
        def assess():
            state = box.run(box.prepare(encoded(plan))['run_id'])
            need(state['status'] == 'completed', 'INBOX_RUN_FAILED')
            return state, project(b.decode(box.get(state['report_ref'])), box.get, selected_raw)
        receive('admitted', 'reports', 'receipt_pair', 'admission', read_file(shop / 'A/receipt.json', MAX_BYTES), T1)
        first, early = assess()
        receive('agent-result', 'reports', 'receipt_pair', 'post', b.encode(post), T2)
        plan.update(assessment_cutoff=T2, assessment_time=T2,
                    revision_basis_ref=box.put(b'Agent report arrived.', 'text/plain'))
        second, pending = assess()
        receive('merchant-read', choice['source'], 'merchant_record', 'readback', observation, readback_received_at)
        plan.update(assessment_cutoff=T3, assessment_time=T3,
                    revision_basis_ref=box.put(b'Readback delivered.', 'text/plain'))
        last, final = assess()
        need(last['previous_id'] == second['run_id'] and second['previous_id'] == first['run_id'], 'HISTORY_CHAIN')
        box.export(last['run_id'], output / 'export')
    decisions = [early, pending, final]
    (output / 'decisions.json').write_bytes(encoded(decisions) + b'\n')
    subprocess.run([sys.executable, '-IB', str(Path(__file__).resolve()), 'replay', str(output / 'export'),
                    str(selection_path), str(output / 'replay')], env=PROCESS_ENV, check=True, timeout=180)
    need(file_json(output / 'replay/decisions.json') == decisions, 'DETACHED_REPLAY_DIFFERS')
    need(len({r['selection_sha256'] for r in decisions}) == 1 and early['receipt_linkage'] == 'not_assessed'
         and early['readback_status'] == pending['readback_status'] == 'missing', 'CUTOFF_OR_SELECTION_CHANGED')
    return decisions


def capture(shop, output, selection_path=None):
    shop, output = Path(shop).resolve(), Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    a, other = [file_json(shop / name / 'agent-report.json') for name in ('A', 'B')]
    observed_a, observed_b = [read_file(shop / name / 'readback.json', MAX_BYTES) for name in ('A', 'B')]
    changed = deepcopy(a)
    changed['result']['output_hash'] = other['result']['output_hash']
    cases = [('correct', a, observed_a, T3), ('other-post', other, observed_a, T3),
             ('other-hash', changed, observed_a, T3), ('other-hash-and-record', changed, observed_b, T3),
             ('unknown-view', a, encoded({'future_view': {'ticket': 'A'}}), T3)]
    for name, changes in (('altered-amount', {'amount': {'currency': 'JPY', 'value': '4000'}}),
                          ('altered-sku-revision', {'sku': 'different-notebook', 'revision': '2'}),
                          ('future-store-time', {'recorded_at': '2026-11-27T09:02:45Z'})):
        envelope = b.decode(observed_a)
        envelope['order'].update(changes)
        post = deepcopy(a)
        post['result']['output_hash'] = b.object_hash(envelope['order'])
        post['result']['side_effects'] = [{'type': b.ACTION, 'tool': envelope['order']['tool'],
                                         'amount': envelope['order']['amount']}]
        arrival = '2026-11-27T09:02:30Z' if name == 'future-store-time' else T3
        cases.append((name, post, encoded(envelope), arrival))
    selection_path = shop / 'selection.json' if selection_path is None else selection_path
    allowance = file_json(selection_path).get('max_store_clock_lead_seconds')
    summary = {}
    for name, post, observation, arrival in cases:
        rows = capture_case(shop, output / name, post, observation, readback_received_at=arrival,
                            selection_path=selection_path)
        final = rows[-1]
        expected_timing = 'not_assessed'
        if allowance is not None and name != 'unknown-view':
            expected_timing = 'conflict' if name == 'future-store-time' and allowance < 15 else 'no_conflict'
        need([r['order_timing']['status'] for r in rows] == ['not_assessed', 'not_assessed', expected_timing],
             'ORDER_TIMING_CONTROL:' + name)
        need(all(r['admission_binding'] == 'matched' and r['decision_allows_immediate_execution'] is True
                 for r in rows), 'ADMISSION_CONTROL:' + name)
        need(final['receipt_linkage'] == ('mismatch' if name == 'other-post' else 'matched'), 'LINKAGE_CONTROL:' + name)
        expected_terms = {'other-hash-and-record': {'order_id', 'operation_id'},
                          'altered-amount': {'amount'}, 'altered-sku-revision': {'sku', 'revision'}}.get(name, set())
        if name == 'unknown-view':
            need(final['readback_status'] == 'unsupported' and
                 set(final['selected_terms'].values()) == {'not_assessed'} and
                 set(final['report_readback'].values()) == {'not_assessed'}, 'UNKNOWN_VIEW_CONTROL')
        else:
            need(final['readback_status'] == 'recorded' and
                 final['selected_terms'] == {k: 'mismatch' if k in expected_terms else 'matched'
                                             for k in ('order_id', 'operation_id', 'tool', 'amount', 'sku', 'revision')},
                 'SELECTED_TERMS_CONTROL:' + name)
            expected_reports = {'output_hash'} if name in ('other-post', 'other-hash') else set()
            need(final['report_readback'] == {k: 'mismatch' if k in expected_reports else 'matched'
                                             for k in ('outcome', 'output_hash', 'side_effects', 'policy_violations')},
                 'REPORT_READBACK_CONTROL:' + name)
        summary[name] = rows
    (output / 'SUMMARY.json').write_bytes(encoded(summary) + b'\n')
    print(f'{len(summary)} local order histories, three revisions each, reproduced from the exports.')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    make = sub.add_parser('capture')
    make.add_argument('shop', type=Path)
    make.add_argument('output', type=Path)
    make.add_argument('--selection', type=Path, help="buyer's retained pre-checkout selection for order A in this example")
    redo = sub.add_parser('replay')
    redo.add_argument('export', type=Path)
    redo.add_argument('selection', type=Path)
    redo.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.mode == 'capture':
        capture(args.shop, args.output, args.selection)
    else:
        from order_replay import replay
        replay(args.export, args.selection, args.output, project)


if __name__ == '__main__':
    main()
