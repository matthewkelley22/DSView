# SPDX-License-Identifier: GPL-2.0-or-later
"""Observed burst guarantees, TCG PTP 1.06 section 6.5.2.5.

A count is not a packet length or a prohibition on further waited transfers.
"""


class BurstTracker:
    def __init__(self):
        self.static_mode = None
        self.static_count = None
        self.invalidate()

    def invalidate(self):
        self.parts = {}
        self.remaining = None
        self.direction = None
        self.inconsistent = False
        self.outside_warning = False

    def set_mode(self, static_mode):
        if self.static_mode != static_mode:
            self.invalidate()
            self.static_count = None
        self.static_mode = static_mode

    def observe(self, offset, value, direction):
        self.parts[offset] = value
        if len(self.parts) != 2:
            return None
        count = self.parts[0x19] | self.parts[0x1a] << 8
        self.parts.clear()
        if direction is None:
            self.remaining = self.direction = None
            return None
        if self.static_mode and count:
            if self.static_count is not None and self.static_count != count:
                self.inconsistent = True
                self.remaining = None
                return 'Static burstCount changed from %d to %d' % (self.static_count, count)
            self.static_count = count
        if (self.static_mode and count == 0 and self.direction == direction and
                self.remaining is not None and self.remaining > 0):
            # Static zero during a burst does not revoke the remaining bytes
            # from the nonzero count observed at that burst's start.
            return None
        self.remaining = count
        self.direction = direction
        self.outside_warning = False
        return None

    def account(self, direction):
        # A data transfer breaks any low/high-byte snapshot still in progress.
        self.parts.clear()
        if self.remaining is None or self.direction != direction:
            return 'unobserved_bytes', False
        if self.remaining:
            self.remaining -= 1
            return 'covered_bytes', False
        warn = not self.outside_warning
        self.outside_warning = True
        return 'outside_observed_burst_bytes', warn

    def summary(self, counts):
        return dict(counts, mode=('unknown' if self.static_mode is None else
                                  'static' if self.static_mode else 'dynamic'),
                    inconsistent_count=self.inconsistent)


def empty_burst_counts():
    return dict(covered_bytes=0, outside_observed_burst_bytes=0, unobserved_bytes=0)
