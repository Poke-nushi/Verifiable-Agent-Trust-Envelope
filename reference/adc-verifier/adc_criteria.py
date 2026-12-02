"""Reconcile ADC's reported scenario result with its own reported metrics."""
from decimal import Decimal
from math import isfinite
import re


GROUPS = ("failed_criteria", "agent_conduct", "not_reached")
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


def check_criteria(summary, metrics, location, review):
    passed = summary.get("passed")
    failed = summary.get("failed_criteria")
    if type(passed) is not bool or not isinstance(failed, list):
        review.gap("unrecognized_scenario_result", location)
    elif passed != (not failed):
        review.conflict("reported_scenario_result_disagrees", location)

    for group in GROUPS:
        items = summary.get(group, [] if group != "failed_criteria" else None)
        loc = dict(location, field=group)
        if not isinstance(items, list):
            review.gap("unrecognized_criterion_list", loc)
            continue
        for index, item in enumerate(items):
            src = dict(loc, index=index)
            match = CLAIM.fullmatch(item) if isinstance(item, str) and len(item) <= 512 else None
            if not match:
                review.gap("unrecognized_criterion_statement", src)
                continue
            metric, stated, sign, limit = match.groups()
            observed = numeric(metrics.get(metric))
            if observed is None:
                review.gap("criterion_metric_unavailable", dict(src, metric=metric))
                continue
            value, bound = Decimal(stated), Decimal(limit)
            if value not in (displayed(observed), Decimal(str(metrics[metric]))):
                review.conflict("criterion_value_differs_from_reported_metric", dict(src, metric=metric, stated=stated, reported=metrics[metric]))
            # Equal printed numbers can straddle a threshold before rounding.
            if (sign == ">" and value < bound) or (sign == "<" and value > bound):
                review.conflict("criterion_comparison_disagrees", dict(src, metric=metric, stated=stated, comparison=sign, limit=limit))
