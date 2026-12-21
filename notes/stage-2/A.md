# Item A (stage-2 versions.py) - implementer-2-backup
- Status: done. tests.test_versions_eco 50/50 pass; test_domain/test_exposure/test_planner unaffected (see commit).
- Keys: plain tuple; wren (maj,min,pat,pre) pre=(1,) for none else (0, idents...) numeric (1,n,"") < ... alnum (0,0,str); heron (epoch, release w/o trailing zeros, (suffix rank, n)); crane (epoch, upstream pairs, revision pairs) with weights ~=0 < end=1 < letters 2+ord < '.'=200 < '+'=201, a terminator pair makes a missing run compare as empty.
- Decision: crane revision split at the last '-'; upstream may not contain '-'.
- Shim for old names: parse(text) (1 arg) -> plain tuple/None; parse_range(r) plain; in_range(key, parsed) 2-arg; in_any, valid_package, valid_id unchanged. New: parse(e,t), compare, same, in_range(e,v,rng), parse_range_in(e,rng).
- lru_cache on (ecosystem,text) for speed.
