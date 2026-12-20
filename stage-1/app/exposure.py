"""What runs, what it is exposed to, and what that weighs (spec sections 8, 9 and 11)."""
from app.versions import in_range, parse_version

DAYS_TO_FIX = ((90, 7), (70, 30), (40, 90), (0, 180))      # severity floor, days


def fix_by(opened_day, severity):
    return opened_day + next(days for floor, days in DAYS_TO_FIX if severity >= floor)


def weight(criticality, severity, exploited_day, fix_by_day, d):
    """An open exposure's weight on day `d`."""
    exploited = exploited_day is not None and exploited_day <= d
    return criticality * severity * (10 if exploited else 1) * (5 if d > fix_by_day else 1)


class Engine:
    """The fleet's state and the exposures it implies. Callers validate what they pass.

    `state` is a plain JSON-serialisable dict, and all there is to restore:
      deployments {id: {team_id, criticality: [[from day, value], ...], windows, packages,
                        last_scan_day}}
      releases    {package: {version: day}}
      advisories  {id: the advisory as section 7 shows it}
      exposures   {deployment id: {advisory id: {opened_day, fix_by}}}, the open ones
    """

    def __init__(self, state=None):
        self.state = state if state is not None else {
            "deployments": {}, "releases": {}, "advisories": {}, "exposures": {}}
        self._by_package = {}       # package -> ids of its advisories
        for advisory_id, advisory in self.state["advisories"].items():
            self._by_package.setdefault(advisory["package"], []).append(advisory_id)

    def add_deployment(self, dep_id, team_id, criticality, windows):
        self.state["deployments"][dep_id] = {
            "team_id": team_id, "criticality": [[0, criticality]], "windows": list(windows),
            "packages": {}, "last_scan_day": None}
        self.state["exposures"][dep_id] = {}

    def record_release(self, package, version, day):
        self.state["releases"].setdefault(package, {})[version] = day

    def apply_scan(self, dep_id, day, packages):
        """Replace what a deployment runs. An exposure that still holds keeps its days."""
        deployment = self.state["deployments"][dep_id]
        deployment["packages"], deployment["last_scan_day"] = dict(packages), day
        held = self.state["exposures"][dep_id]
        self.state["exposures"][dep_id] = {
            advisory_id: held.get(advisory_id) or self._opened(advisory_id, day)
            for package, version in packages.items()
            for advisory_id in self._by_package.get(package, ())
            if self._covers(advisory_id, version)}

    def publish_advisory(self, adv, day):
        advisory_id, package = adv["advisory_id"], adv["package"]
        self.state["advisories"][advisory_id] = {
            "advisory_id": advisory_id, "package": package, "ranges": adv["ranges"],
            "severity": adv["severity"], "likelihood": adv["likelihood"],
            "published_day": day, "exploited_day": None}
        self._by_package.setdefault(package, []).append(advisory_id)
        for dep_id, deployment in self.state["deployments"].items():
            running = deployment["packages"].get(package)
            if running is not None and self._covers(advisory_id, running):
                self.state["exposures"][dep_id][advisory_id] = self._opened(advisory_id, day)

    def flag_exploited(self, adv_id, day):
        self.state["advisories"][adv_id]["exploited_day"] = day

    def change(self, dep_id, day, criticality=None, windows=None):
        deployment = self.state["deployments"][dep_id]
        if criticality is not None:
            deployment["criticality"].append([day, criticality])
        if windows is not None:
            deployment["windows"] = list(windows)

    def exposures(self, day, dep_ids=None, after=("", "")):
        """The open exposures as section 9 shows them, in order, one at a time: those of
        `dep_ids` (default: every deployment) that sort after the pair `after`."""
        for dep_id in sorted(self.state["deployments"] if dep_ids is None else dep_ids):
            if dep_id < after[0]:
                continue
            packages = self.state["deployments"][dep_id]["packages"]
            for advisory_id, held in sorted(self.state["exposures"][dep_id].items()):
                if (dep_id, advisory_id) <= after:
                    continue
                advisory = self.state["advisories"][advisory_id]
                yield {"deployment_id": dep_id, "advisory_id": advisory_id,
                       "package": advisory["package"], "version": packages[advisory["package"]],
                       "opened_day": held["opened_day"], "fix_by": held["fix_by"],
                       "exploited": advisory["exploited_day"] is not None,
                       "overdue": day > held["fix_by"]}

    def open_exposures(self, day):
        return list(self.exposures(day))

    def summary(self, day):
        count = overdue = exploited = risk = 0
        for dep_id, held in self.state["exposures"].items():
            criticality = self._criticality(dep_id, day)
            for advisory_id, exposure in held.items():
                advisory = self.state["advisories"][advisory_id]
                count += 1
                overdue += day > exposure["fix_by"]
                exploited += advisory["exploited_day"] is not None
                risk += weight(criticality, advisory["severity"], advisory["exploited_day"],
                               exposure["fix_by"], day)
        return {"day": day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    def planner_deployments(self):
        return {dep_id: {"criticality": d["criticality"][-1][1], "windows": list(d["windows"]),
                         "packages": dict(d["packages"])}
                for dep_id, d in self.state["deployments"].items()}

    def planner_releases(self):
        return {package: sorted(versions, key=parse_version)
                for package, versions in self.state["releases"].items()}

    def planner_advisories(self):
        return {advisory_id: {name: a[name] for name in
                              ("package", "ranges", "severity", "exploited_day")}
                for advisory_id, a in self.state["advisories"].items()}

    def _criticality(self, dep_id, day):
        """A deployment's criticality on `day`: the last one set by then."""
        return [value for since, value in self.state["deployments"][dep_id]["criticality"]
                if since <= day][-1]

    def _covers(self, advisory_id, version):
        return any(in_range(version, r) for r in self.state["advisories"][advisory_id]["ranges"])

    def _opened(self, advisory_id, day):
        severity = self.state["advisories"][advisory_id]["severity"]
        return {"opened_day": day, "fix_by": fix_by(day, severity)}
