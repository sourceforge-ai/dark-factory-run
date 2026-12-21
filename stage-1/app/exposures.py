"""W3 (stub): keeps exposures consistent with advisories and scans."""


def on_change(state, day):
    """Called by W2 handlers after a mutation of advisories/scans/exploited/changes.
    Must keep opened_day/fix_by of pairs still holding, open new ones (opened_day=day),
    close those that stopped holding; incremental, not a full rescan."""
    return None
