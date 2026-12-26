import tempfile
import unittest
from unittest import mock

from models import DomainSpec, QueryResult, Snapshot
from monitor.collect import Collected
from monitor.engine import run_domain_cycle


class TestMonitorDeletionRace(unittest.TestCase):
    def test_dns_view_late_result_after_group_replacement_cannot_touch_sibling(self):
        from monitor.repository import MonitorStateRepository
        from monitor.engine import run_full_cycle

        servers = ['192.0.2.1', '192.0.2.2']
        a = dict(name='app.example', type='A', resolver_group_id='west', resolver_servers=servers[:1])
        txt = dict(a, type='TXT', resolver_group_id='east', resolver_servers=servers[1:])
        domains = [a, txt]
        with tempfile.TemporaryDirectory() as directory:
            repo = MonitorStateRepository({}, {}, directory, domains)
            repo.configure(dict(domains=domains, servers=servers))
            leases = repo.capture()
            calls = []

            def collect(domain, server):
                calls.append((domain.name, domain.type, server))
                if domain.type == 'A':
                    repo.configure(dict(domains=[dict(a, resolver_servers=servers[1:]), txt], servers=servers))
                return Collected(QueryResult(server, domain.name, domain.type, 'ok', ['late']),
                                 Snapshot(type=domain.type, values=['late'], ts=1))

            with mock.patch('monitor.engine.collect_snapshot', side_effect=collect):
                run_full_cycle(domains_raw=domains, servers=servers, current_results=repo.current,
                               history=repo.history, history_dir=directory, query_fail_counts={},
                               state_repository=repo, target_leases=leases, max_workers=1)
            self.assertEqual(calls, [('app.example', 'A', servers[0]), ('app.example', 'TXT', servers[1])])
            self.assertFalse(repo.valid(leases['app.example [DNS:A:west]']))
            self.assertTrue(repo.valid(leases['app.example [DNS:TXT:east]']))
            self.assertFalse(repo.current['app.example [DNS:A:west]'])
            self.assertEqual(set(repo.current['app.example [DNS:TXT:east]']), {servers[1]})

    def test_domain_removed_during_query_is_not_recreated(self):
        current = {}
        history = {}

        def collect_after_removal(domain, server):
            current.pop(domain.name, None)
            history.pop(domain.name, None)
            return Collected(
                query=QueryResult(
                    server=server,
                    domain=domain.name,
                    rtype="A",
                    status="ok",
                    values=["1.2.3.4"],
                ),
                snapshot=Snapshot(type="A", values=["1.2.3.4"], ts=1),
            )

        with tempfile.TemporaryDirectory() as history_dir, \
                mock.patch("monitor.engine.collect_snapshot", side_effect=collect_after_removal):
            result = run_domain_cycle(
                domain=DomainSpec(name="removed.example", type="A"),
                servers=["8.8.8.8"],
                current_results=current,
                history=history,
                history_dir=history_dir,
                query_fail_counts={},
                max_workers=1,
            )

        self.assertEqual(result, [])
        self.assertNotIn("removed.example", current)
        self.assertNotIn("removed.example", history)


if __name__ == "__main__":
    unittest.main()
