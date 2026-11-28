"""Emergency message prioritisation and priority queueing."""
import heapq
import itertools

CRITICAL, HIGH, NORMAL, LOW = 0, 1, 2, 3

PRIORITY_NAMES = {CRITICAL: "CRITICAL", HIGH: "HIGH", NORMAL: "NORMAL", LOW: "LOW"}
PRIORITY_DESC = {
    CRITICAL: "Life-threatening SOS (trapped, injured, fire, medical)",
    HIGH: "Rescue coordination (evacuation, supplies, missing persons)",
    NORMAL: "Situational updates and status reports",
    LOW: "Routine traffic (check-ins, telemetry, tests)",
}
# delivery deadlines used for the reliability metric (ms)
DEADLINE_MS = {CRITICAL: 2000, HIGH: 5000, NORMAL: 10000, LOW: 20000}

KEYWORDS = {
    CRITICAL: ["sos", "trapped", "bleeding", "unconscious", "not breathing", "collapsed",
               "fire", "drowning", "heart attack", "critical", "dying", "injured",
               "life threatening", "buried", "severe"],
    HIGH: ["evacuate", "evacuation", "rescue team", "medical supplies", "ambulance",
           "need water", "shelter", "missing", "urgent", "flood level", "food",
           "medicine", "gas leak", "road blocked"],
    LOW: ["check-in", "check in", "routine", "test", "weather", "battery report",
          "telemetry", "heartbeat", "log"],
}

TEMPLATES = {
    CRITICAL: [
        "SOS: family trapped under collapsed building, send help",
        "Person unconscious and bleeding near the bridge",
        "Fire spreading in shelter block B, people injured",
        "Child drowning in flooded street, critical",
        "Heart attack victim at relief camp, life threatening",
        "Two people buried under debris, severe injuries",
    ],
    HIGH: [
        "Need medical supplies at camp 3 urgently",
        "Rescue team required to evacuate east sector",
        "Ambulance needed for elderly residents",
        "Flood level rising, evacuation of school required",
        "Missing person reported near river bank",
        "Gas leak detected, road blocked on main street",
    ],
    NORMAL: [
        "Team Alpha reached sector 4, area cleared",
        "Relief truck arrived at distribution point",
        "Power restored in north zone",
        "Volunteers assigned to shelter duty",
        "Situation stable at hospital perimeter",
    ],
    LOW: [
        "Routine check-in from responder unit",
        "Battery report: device at 60 percent",
        "Weather update: light rain expected",
        "Network test packet",
        "Telemetry heartbeat from relay",
    ],
}


def classify(text):
    """Keyword-based emergency classifier: returns a priority level."""
    t = text.lower()
    for level in (CRITICAL, HIGH, LOW):
        if any(k in t for k in KEYWORDS[level]):
            return level
    return NORMAL


class MessageQueue:
    """Bounded outgoing queue.

    prioritised=True : priority queue; when full, the lowest-priority message is
                       evicted first (intelligent traffic management).
    prioritised=False: FIFO drop-tail queue (baseline).
    """

    def __init__(self, prioritised=True, max_size=90):
        self.prioritised = prioritised
        self.max_size = max_size
        self._heap = []
        self._seq = itertools.count()

    def _key(self, msg):
        return msg.priority if self.prioritised else 0

    def push(self, msg):
        """Adds msg; returns the message dropped due to overflow (or None)."""
        if len(self._heap) < self.max_size:
            heapq.heappush(self._heap, (self._key(msg), next(self._seq), msg))
            return None
        if not self.prioritised:
            return msg                              # drop tail
        worst = max(self._heap)
        if worst[0] > msg.priority:
            self._heap.remove(worst)
            heapq.heapify(self._heap)
            heapq.heappush(self._heap, (self._key(msg), next(self._seq), msg))
            return worst[2]
        return msg

    def pop(self):
        return heapq.heappop(self._heap)[2] if self._heap else None

    def items(self):
        return [m for _, _, m in sorted(self._heap)]

    def __len__(self):
        return len(self._heap)
