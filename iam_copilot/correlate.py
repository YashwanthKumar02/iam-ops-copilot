"""Group signals that share an app or account and overlap in time into one incident."""
import hashlib

WINDOW = 15 * 60
ORDER = ["P1", "P2", "P3", "P4"]


def correlate(signals):
    incidents = []
    for s in sorted(signals, key=lambda s: s["start"]):
        ents = {e for e in (s["app"], s["account"]) if e}
        match = next((i for i in incidents
                      if i["entities"] & ents and s["start"] <= i["end"] + WINDOW
                      and s["kind"] != "stale_credential" and i["signals"][0]["kind"] != "stale_credential"), None)
        if match:
            match["signals"].append(s)
            match["entities"] |= ents
            match["end"] = max(match["end"], s["end"])
            match["priority"] = min(match["priority"], s["priority"], key=ORDER.index)
        else:
            incidents.append({"signals": [s], "entities": ents, "start": s["start"], "end": s["end"],
                              "priority": s["priority"]})
    for i in incidents:
        first = i["signals"][0]
        kinds = sorted({s["kind"] for s in i["signals"]})
        target = first["account"] or first["app"]
        i["title"] = f"{' + '.join(kinds)} on {target}"
        # Stable key, so re-running the pipeline updates the same ticket instead of opening another.
        i["key"] = hashlib.sha1(f"{first['kind']}|{target}|{first['start'] // 3600}".encode()).hexdigest()[:12]
        i["entities"] = sorted(i["entities"])
    return incidents
