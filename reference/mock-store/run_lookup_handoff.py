"""Run two alternative histories of a single synthetic checkout with separate agent processes."""

from contextlib import contextmanager
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lookup_desk import LookupDesk, Window, assess, b
from run_handoff import JOB, PRINCIPAL, at, sample


def buyer(records):
    # The controller selects the original terms independently of subsequent replies.
    window = Window(b.reference(records["selection"])["uri"], "T-41", "api", "web", 30, at(30))
    desk = LookupDesk(job=JOB, principal=PRINCIPAL, at=at(7), original=window,
                      read=lambda job, slot: records.get(slot))
    desk.coverage(clear=["api", "web"], exclusive=True)
    desk.quote(window)
    return desk


@contextmanager
def agent(desk, budget):
    """The parent keeps the session handle and supplier. The agent sees only authorized views."""
    worker = desk.assign(until=at(60), compare=True, inquire=True, covers_prior=True, max_yen=budget)
    with subprocess.Popen([sys.executable, "-IB", str(Path(__file__).resolve()), "--agent"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        def review():
            view = desk.snapshot(worker)
            child.stdin.write(b.encode(view) + b"\n")
            child.stdin.flush()
            decision = b.decode(child.stdout.readline(b.MAX_BYTES + 1))
            order, lookup = view["order"], view["lookup"]
            attempt = lookup["attempt"]
            cost = attempt["spent_yen"] if attempt else 0
            print(order["status"], decision["reason"], lookup["usage"],
                  "cost (JPY)", "unknown" if cost is None else cost)
            return decision["request"]

        try:
            yield worker, review
        finally:
            child.kill()
            child.wait()
            desk.retire()


def show_sends(desk):
    print("Lookup messages sent", sum(e["event"] == "send" for e in desk.audit()))


def run():
    records = sample()
    reservation = records.pop("reservation")
    print("First agent stops before sending")
    desk = buyer(records)
    with agent(desk, 30) as (_, review):
        review()
    with agent(desk, 30) as (worker, review):
        desk.send(worker, review())
        desk.process(reservation)
        desk.deliver(bill=True, outcome=True, copy=True)
        review()
    show_sends(desk)

    print("First agent loses the lookup reply")
    desk = buyer(records)
    with agent(desk, 30) as (worker, review):
        desk.send(worker, review())
        desk.process(reservation)
    with agent(desk, None) as (_, review):
        review()
        desk.advance(at(31))
        desk.deliver(copy=True)
        review()
    show_sends(desk)


if __name__ == "__main__":
    if sys.argv[1:] == ["--agent"]:
        for line in sys.stdin.buffer:
            sys.stdout.buffer.write(b.encode(assess(b.decode(line))) + b"\n")
            sys.stdout.buffer.flush()
    else:
        run()
