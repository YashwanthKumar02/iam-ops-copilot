"""detect -> correlate -> retrieve -> triage -> ticket -> store."""
from . import detect, itsm, store, triage
from .correlate import correlate
from .runbooks import Index


def handle(db, incidents, index=None, outbox="outbox"):
    index = index or Index()
    done = []
    for inc in incidents:
        query = inc["title"] + " " + " ".join(s["detail"] for s in inc["signals"])
        passages = index.search(query)
        note = triage.triage(inc, passages)
        ticket = itsm.send(itsm.payload(inc, note), outbox=outbox)
        store.save_incident(db, inc, note, ticket)
        done.append({**inc, "triage": note, "ticket": ticket})
    return done


def run(db, now, extra_signals=(), outbox="outbox"):
    return handle(db, correlate(detect.run_all(db, now) + list(extra_signals)), outbox=outbox)
