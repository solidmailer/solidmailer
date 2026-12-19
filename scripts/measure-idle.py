#!/usr/bin/env python3
"""Measure a named group of local mail services on a disposable Linux host."""
import argparse
import json
import os
from pathlib import Path
import statistics
import time


def snapshot(names):
    memory = 0
    ticks = {}
    seen = set()
    for process in Path("/proc").glob("[0-9]*"):
        try:
            name = Path(os.readlink(process / "exe")).name
            if name not in names:
                continue
            stat = (process / "stat").read_text().rsplit(")", 1)[1].split()
            pss = next(int(line.split()[1]) for line in
                       (process / "smaps_rollup").read_text().splitlines()
                       if line.startswith("Pss:"))
        except (FileNotFoundError, ProcessLookupError, StopIteration):
            continue
        seen.add(name)
        memory += pss
        ticks[(process.name, stat[19])] = int(stat[11]) + int(stat[12])
    if names - seen:
        raise SystemExit("Missing services: " + ", ".join(sorted(names - seen)))
    return memory, ticks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("services", nargs="+", help="Executable names, e.g. solidmailer postgres rspamd")
    names = set(parser.parse_args().services)
    time.sleep(10)
    start = time.monotonic()
    memory, previous = snapshot(names)
    samples = [memory]
    ticks = 0
    for _ in range(6):
        time.sleep(5)
        memory, current = snapshot(names)
        samples.append(memory)
        ticks += sum(t - previous.get(key, t) for key, t in current.items())
        previous = current
    seconds = time.monotonic() - start
    print(json.dumps({
        "services": sorted(names),
        "seconds": round(seconds, 2),
        "median_pss_mib": round(statistics.median(samples) / 1024, 1),
        "avg_cpu_pct_of_one_core": round(100 * ticks / os.sysconf("SC_CLK_TCK") / seconds, 2),
    }))


if __name__ == "__main__":
    main()
