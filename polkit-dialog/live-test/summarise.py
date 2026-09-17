#!/usr/bin/env python3
"""Print [fido-test] state lines as a compact timeline.

  summarise.py [FIELD,FIELD,...] < watch.log
  xz -dc ../plans/live-test-2026-09-16/journal-2026-09-16-1600-2040.log.xz | summarise.py prompt,keyMode,statusText

Each line shows the UTC time, the event, and the chosen state fields (defaults below). Lines that are
not [fido-test] state lines are printed only if they are watcher or layer markers.
"""

import json
import re
import sys

DEFAULT = ["prompt", "supplementary", "responseRequired", "submitted", "cueSeen", "devicesCounted",
           "deviceCount", "pending", "cardShown", "keyMode", "waitingMode", "blink", "errorFlash", "focus"]

keys = sys.argv[1].split(",") if len(sys.argv) > 1 else DEFAULT
for line in sys.stdin:
    line = line.rstrip()
    match = re.match(r".*\[fido-test\] (\S+) (\S+) (\{.*\})$", line)
    if not match:
        if "[layer]" in line or "[watch]" in line:
            print(line)
        continue
    stamp, event, state = match.group(1), match.group(2), json.loads(match.group(3))
    print(stamp[11:23], event.ljust(22), " ".join(f"{k}={state.get(k)!r}" for k in keys))
