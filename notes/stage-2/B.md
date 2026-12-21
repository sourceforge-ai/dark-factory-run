# Item B (ecosystem plumbing) - implementer-backup
Approach: package identity = (ecosystem, name); `catalog.pkey(eco, name)` = "eco/name" keys state collections.
State: releases {pkey: {ecosystem, package, versions:[{version as released, day}]}}; advisories carry ecosystem; deployment packages [{ecosystem, package, version as latest scan wrote}] ordered by (ecosystem, package); exposures carry ecosystem (identity still (deployment, advisory)).
All version logic goes through versions.parse(ecosystem, text) keys (lru cached). Helper for D: catalog.find_release(state, eco, pkg, text) -> {ecosystem, package, version (as released), day} | None (same-version match), catalog.pkey, catalog.check_version, catalog.eco_of(body).
Yanks (item D): not in B; suggested collection "yanks" keyed catalog.pkey(eco, pkg) -> {ecosystem, package, yanked:[{version as released, day}]}, compared with versions.parse keys.
plans.py: a rank-space adapter lets the stage-1 planner work per (ecosystem, package) until item C replaces the planner (versions -> rank among released same-version classes, bounds -> count of older ranks); upgrade names the release as released.
Exposures: index keyed by (ecosystem, package); GET /exposures?ecosystem= (422 unless exactly one of the four).
## D3 test changes in stage-2 copies of stage-1 tests (shape grew only: added "ecosystem": "plain")
- tests/test_http_plans.py: upgrade keys; tests/test_exposure.py: exposure object keys and exposure row; tests/test_domain.py: advisory, release, deployment packages shapes (R16, R17, R18, R19, R21, R23-R26, R28); tests/test_closing.py: xp() exposure helper and replayed release response (R37).
