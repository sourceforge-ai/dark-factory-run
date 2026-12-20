"""Stub (W2): exposure engine. Builder replaces the bodies."""


def fix_by(opened_day, severity):
    raise NotImplementedError


def weight(criticality, severity, exploited_day, fix_by_day, d):
    raise NotImplementedError


class Engine:
    """All state lives in self.state, a plain JSON-serialisable dict."""

    def __init__(self, state=None):
        self.state = state if state is not None else {}

    def add_deployment(self, dep_id, team_id, criticality, windows):
        raise NotImplementedError

    def record_release(self, package, version, day):
        raise NotImplementedError

    def apply_scan(self, dep_id, day, packages):
        raise NotImplementedError

    def publish_advisory(self, adv, day):
        raise NotImplementedError

    def flag_exploited(self, adv_id, day):
        raise NotImplementedError

    def change(self, dep_id, day, criticality=None, windows=None):
        raise NotImplementedError

    def open_exposures(self, day):
        raise NotImplementedError

    def summary(self, day):
        raise NotImplementedError

    def planner_deployments(self):
        raise NotImplementedError

    def planner_releases(self):
        raise NotImplementedError

    def planner_advisories(self):
        raise NotImplementedError
