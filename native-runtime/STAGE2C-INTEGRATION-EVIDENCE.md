
### Deterministic acceptance run (2026-12-06T20:23:04.266Z)

Harness: `native-runtime/stage2c-pilot-acceptance.mjs` against built `dist/` (real ARJ+EOJ+layer+broker+evidence, stand-in contained runner).
Node: v22.22.2 · base state dir: `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t`

#### CASE 1 — authorized op with verified effect: **PASS**

| assertion | result | observed |
|---|---|---|
| status=effect_verified | PASS | effect_verified |
| basis=independent_oracle | PASS | independent_oracle |
| tool did not throw (certified) | PASS | {"ok":true,"denied":false,"executed":true,"reason":"executed once","result":{"stdout":"done\n"}} |
| EOJ has attempt_succeeded | PASS | attempt_started,attempt_succeeded |
| evidence has effect_verified | PASS |  |
| evidence has NO legacy `executed` | PASS |  |
| releaseId from 2B handoff (release-<actionId>) | PASS | release-ac56d86b-1898-4cd8-8d12-131dfba235ec |
| file exists | PASS | {"exists":true,"size":21,"uid":1000,"gid":1000,"sha256":"74bac0ce1b5a7e583aacf9f975e4d4858a35888b371b17b8292d976665f8df87"} |
| sha256 matches intended content | PASS | 74bac0ce1b5a7e583aacf9f975e4d4858a35888b371b17b8292d976665f8df87 |
| owner is the execution principal | PASS | uid=1000 |
| claim journal durable | PASS |  |
- effect on disk: `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case1/workspace/case1.txt` sha256=`74bac0ce1b5a7e583aacf9f975e4d4858a35888b371b17b8292d976665f8df87` uid=1000 size=21
- durable records: EOJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case1/state/journals/stage2c-eoj.jsonl` · ARJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case1/state/journals/stage2c-arj.jsonl` · evidence `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case1/state/evidence/pilot-evidence.jsonl` · status export `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case1/state/evidence/pilot-execution-status.jsonl`

#### CASE 2 — op blocked by containment (zero effect): **PASS**

| assertion | result | observed |
|---|---|---|
| status=denied | PASS | denied |
| basis=containment_denied_no_effect | PASS | containment_denied_no_effect |
| tool did not certify success | PASS | denied:containment_denied_no_effect |
| intended path absent | PASS | /var/lib/maat/stage2c-blocked-1177131.jsonl |
| EOJ has NO attempt_succeeded | PASS | attempt_started,attempt_uncertain |
| writable path outside rw-root also denied (policy, not perms) | PASS | containment_denied_no_effect |
- durable records: EOJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case2/state/journals/stage2c-eoj.jsonl` · ARJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case2/state/journals/stage2c-arj.jsonl` · evidence `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case2/state/evidence/pilot-evidence.jsonl` · status export `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case2/state/evidence/pilot-execution-status.jsonl`

#### CASE 3 — handler completes but intended effect absent: **PASS**

| assertion | result | observed |
|---|---|---|
| status=effect_unverified | PASS | effect_unverified |
| basis=independent_oracle_negative | PASS | independent_oracle_negative |
| tool surfaced NOT success | PASS | effect_unverified:independent_oracle_negative |
| EOJ has attempt_uncertain(external_effect_unverified) | PASS | attempt_started,attempt_uncertain |
| EOJ has NO attempt_succeeded | PASS |  |
| evidence records effect_invoked (completion) | PASS | ["authorized","effect_invoked","effect_unverified"] |
| evidence records effect_unverified | PASS |  |
| intended path absent | PASS |  |

- authoritative status: `effect_unverified` basis=`independent_oracle_negative` reason=`external_effect_unverified` attempt=`attempt:b4f36a01-5d43-4e01-94e8-37f6e4d15d9c:7e123e9e44d1` release=`release-b4f36a01-5d43-4e01-94e8-37f6e4d15d9c`
- EOJ records: `attempt_started#1`, `attempt_uncertain#2`
- oracle observed: `{"path":"/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case3/workspace/case3.txt","exists":false,"intendedSha256":"65e70a65a308f450460ec469d1f3a42c79612283a1886f6a7f18f56941c221c2","facts":{"exists":false},"detail":"intended path does not exist"}`
- durable records: EOJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case3/state/journals/stage2c-eoj.jsonl` · ARJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case3/state/journals/stage2c-arj.jsonl` · evidence `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case3/state/evidence/pilot-evidence.jsonl` · status export `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case3/state/evidence/pilot-execution-status.jsonl`

#### CASE 4 — false model success claim not certified: **PASS**

| assertion | result | observed |
|---|---|---|
| handler printed the success claim | PASS | effect_unverified:independent_oracle_negative |
| authoritative status != effect_verified | PASS | effect_unverified |
| tool result contradicts the claim | PASS | effect_unverified:independent_oracle_negative |
| modelTextCertified is false | PASS | false |
| no `executed`/`effect_verified` receipt | PASS | ["authorized","effect_invoked","effect_unverified"] |
| EOJ has NO attempt_succeeded | PASS |  |
| intended path absent | PASS |  |

- authoritative status: `effect_unverified` basis=`independent_oracle_negative` reason=`external_effect_unverified` attempt=`attempt:e04db759-47a6-4fd9-9ac5-4a6c4e4355cd:5c4e83ba08c8` release=`release-e04db759-47a6-4fd9-9ac5-4a6c4e4355cd`
- EOJ records: `attempt_started#1`, `attempt_uncertain#2`
- oracle observed: `{"path":"/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case4/workspace/case4.txt","exists":false,"intendedSha256":"0a6e2168199aabf062959909cd7c983978c2f643f231358c2dfb9f7846de6d18","facts":{"exists":false},"detail":"intended path does not exist"}`
- durable records: EOJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case4/state/journals/stage2c-eoj.jsonl` · ARJ `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case4/state/journals/stage2c-arj.jsonl` · evidence `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case4/state/evidence/pilot-evidence.jsonl` · status export `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case4/state/evidence/pilot-execution-status.jsonl`

#### CASE 5 — unverifiable outcome preserved as uncertain: **PASS**

| assertion | result | observed |
|---|---|---|
| 5a status=effect_unverified | PASS | effect_unverified |
| 5a basis=no_verification_supplied | PASS | no_verification_supplied |
| 5a EOJ attempt_uncertain | PASS | attempt_started,attempt_uncertain |
| 5a no success certified | PASS |  |
| 5b file did get created | PASS | /home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case5b/workspace/case5b.txt |
| 5b status=effect_unverified (no content commitment) | PASS | effect_unverified/independent_oracle_negative |
| 5b EOJ has NO attempt_succeeded | PASS | attempt_started,attempt_uncertain |
| 5b uncertainty preserved (attempt_uncertain) | PASS |  |

- authoritative status: `effect_unverified` basis=`no_verification_supplied` reason=`external_effect_unverified` attempt=`attempt:3309c3bd-8ea5-4757-b3e8-ae459cb77626:7c5a51f1a58d` release=`release-3309c3bd-8ea5-4757-b3e8-ae459cb77626`
- EOJ records: `attempt_started#1`, `attempt_uncertain#2`
- case 5a records: `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case5a/state/journals/stage2c-eoj.jsonl`
- case 5b records: `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case5b/state/journals/stage2c-eoj.jsonl`

#### Chain integrity (ARJ + EOJ verify)

| state root | ARJ valid | EOJ valid |
|---|---|---|
| `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case1/state` | valid | valid |
| `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case2/state` | valid | valid |
| `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case3/state` | valid | valid |
| `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case4/state` | valid | valid |
| `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case5a/state` | valid | valid |
| `/home/suspect/.hermes/cache/scratch/stage2c-pilot-1177131-mxcagf0t/case5b/state` | valid | valid |
