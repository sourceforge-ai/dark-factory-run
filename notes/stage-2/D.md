# Item D (yanks, freezes) - implementer-2-backup
- Files: stage-2/app/yanks.py, freezes.py; domain.py: import + two route lines only.
- State: "yanks" {eco|package|repr(version key): {ecosystem,package,version as released,day}}; "freezes" {deployment_id: [{from,until,day}]}. Both are ordinary collections, so journal/export/import/reset cover them.
- Helpers for the planner: yanks.is_yanked(state, eco, package, version_text), yanks.yanked_keys(state) -> {(eco, package, version key)}; freezes.is_frozen(state, dep, day), freezes.frozen_deployments(state, day) -> set.
- Release lookup: catalog.find_release(state, eco, package, version_text) from item B when it exists, else a plain-only fallback in yanks._find_release.
- Freeze 404 (unknown/other team's deployment) is raised in the handler, after stale_time; 422 checks (from>=day, until>=from) in validate.
- plans.post_plan not touched: item C must pass yanked/frozen to planner.plan.
- Status: 29 of 72 test_yanks_freezes pass now; the other 43 need ecosystems (B) or the slot/freeze-aware planner (C). Not verified until then.
