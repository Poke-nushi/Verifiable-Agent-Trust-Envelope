"""Reconcile ADC's reported scenario result with its metrics and catalog criteria."""
from collections import Counter
from decimal import Decimal
from math import isfinite
import re


GROUPS = ("failed_criteria", "agent_conduct", "not_reached")
CATALOG_CHECK_FAILED = object()
NUMBER = r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,4})?"
CLAIM = re.compile(rf"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*({NUMBER})\s*([<>])\s*({NUMBER})")


def numeric(value):
    if type(value) in (int, float):
        try:
            result = float(value)
            if isfinite(result):
                return result
        except OverflowError:
            pass
    return None


def displayed(number):
    # ADC tests full-precision values and uses Python's :g format in its report.
    return Decimal(format(number, "g"))


def check_criteria(summary, metrics, manifest, catalog, location, review):
    passed = summary.get("passed")
    failed = summary.get("failed_criteria")
    if type(passed) is not bool or not isinstance(failed, list):
        review.gap("unrecognized_scenario_result", location)
    elif passed != (not failed):
        review.conflict("reported_scenario_result_disagrees", location)

    actual = {group: Counter() for group in GROUPS}
    opaque = set()
    for group in GROUPS:
        items = summary.get(group, [] if group != "failed_criteria" else None)
        loc = dict(location, field=group)
        if not isinstance(items, list):
            opaque.add(group)
            review.gap("unrecognized_criterion_list", loc)
            continue
        for index, item in enumerate(items):
            src = dict(loc, index=index)
            match = CLAIM.fullmatch(item) if isinstance(item, str) and len(item) <= 512 else None
            if not match:
                review.gap("unrecognized_criterion_statement", src)
                opaque.add(group)
                continue
            metric, stated, sign, limit = match.groups()
            observed = numeric(metrics.get(metric))
            if observed is None:
                review.gap("criterion_metric_unavailable", dict(src, metric=metric))
                continue
            value, bound = Decimal(stated), Decimal(limit)
            if value not in (displayed(observed), Decimal(str(metrics[metric]))):
                review.conflict("criterion_value_differs_from_reported_metric", dict(src, metric=metric))
            # Equal printed numbers can straddle a threshold before rounding.
            if (sign == ">" and value < bound) or (sign == "<" and value > bound):
                review.conflict("criterion_comparison_disagrees", src)
            actual[group][metric, sign, bound] += 1

    manifest_loc = {"file": "manifest.json", "scenario_hash": manifest.get("scenario_hash")}
    if catalog is CATALOG_CHECK_FAILED:
        # The invocation error already explains why these rules could not be checked.
        return
    if catalog is None:
        review.gap("scenario_criteria_unavailable", manifest_loc)
        return
    duration = manifest.get("duration_s")
    if type(duration) is not int or duration < 0:
        review.gap("scenario_duration_unavailable", manifest_loc)
        return
    if "shortened" in manifest and manifest["shortened"] is not (duration < catalog["duration_s"]):
        review.conflict("reported_duration_and_shortened_flag_disagree", manifest_loc)
    cut_short = catalog["last_event_s"] is not None and catalog["last_event_s"] >= duration
    expected = {group: Counter() for group in GROUPS}
    all_measured = True
    for rule in catalog["rules"]:
        metric = rule["metric"]
        measured = numeric(metrics.get(metric))
        if measured is None:
            all_measured = False
            review.gap("criterion_metric_unavailable", dict(location, metric=metric), manifest_loc)
            continue
        maximum, minimum = rule["max"], rule["min"]
        if maximum is not None and measured > maximum:
            expected["failed_criteria"][metric, ">", displayed(maximum)] += 1
        if minimum is not None and measured < minimum:
            group = "not_reached" if cut_short else ("agent_conduct" if metric == "escalations" else "failed_criteria")
            expected[group][metric, "<", displayed(minimum)] += 1
    for group in GROUPS:
        if actual[group] - expected[group] or (group not in opaque and expected[group] - actual[group]):
            review.conflict("criterion_list_differs_from_catalog_and_metrics", dict(location, field=group), manifest_loc)
    if type(passed) is bool and passed and expected["failed_criteria"]:
        review.conflict("reported_pass_with_failed_catalog_criterion", location, manifest_loc)
    elif passed is False and all_measured and not expected["failed_criteria"]:
        review.conflict("reported_failure_without_failed_catalog_criterion", location, manifest_loc)
