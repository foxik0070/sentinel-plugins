"""capacity_detector: the finding goes away once the disk is below the threshold.

The collector writes a `SERVER:` header into capacity.log for every host it
went through, even with nothing under it. The detector used to reconcile only
servers with at least one mount over the threshold, so a host that had been
cleaned up never appeared in the batch and its DISK_FULL stayed open (the host
reported 94 % long after the cleanup to 66 %).
"""
import os
import sys
import unittest
from unittest import mock

from sentinel.plugins import capacity_detector


class TestCapacityReconcile(unittest.TestCase):
    def _run(self, lines):
        det = capacity_detector.Detector("capacity_detector")
        with mock.patch.object(capacity_detector.api, 'report_problem') as rep, \
             mock.patch.object(capacity_detector.api, 'reconcile_issues') as rec, \
             mock.patch.object(capacity_detector.api, 'get_infrastructure_label',
                               return_value='OTHER'):
            det.process(lines, '/var/log/sentinel/logs/capacity.log')
        return rep, rec

    def test_server_without_mounts_is_reconciled_empty(self):
        rep, rec = self._run(["SERVER: host-a", "SERVER: nas",
                              "/dev/sda1 1T 900G 100G 90% /data"])
        rep.assert_called_once()
        calls = {c.kwargs['host']: c.args[1] for c in rec.call_args_list}
        self.assertEqual(calls['host-a'], set(), 'host-a has nothing over the threshold: close')
        self.assertEqual(calls['nas'], {'DISK_FULL|nas|/data'})

    def test_server_missing_from_sweep_is_not_touched(self):
        """A host that did not connect is not in the batch: leave its findings alone."""

        _, rec = self._run(["SERVER: nas", "/dev/sda1 1T 900G 100G 90% /data"])
        self.assertEqual([c.kwargs['host'] for c in rec.call_args_list], ['nas'])


if __name__ == '__main__':
    unittest.main()
