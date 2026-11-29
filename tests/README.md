# Regression tests

Tests mirror library domains: `cloud`, `devices`, `push`, `streaming`, `cli`,
`shared`, and `compat`. Developer/qualification scripts are under `tools`.

Run all tests with `python -m pytest`, or a family with
`python -m pytest tests/cloud`. Fixtures stay in `fixtures/`. Use `ROOT`,
`FIXTURES` and `resolve_test_module()` from `tests._paths` rather than assuming a test's
parent directory. Existing synthetic/offline controls remain offline.

Talk tests share opt-in TLS fixtures and loopback peers through
`streaming/_talk_tls.py`, and synthetic G.711/record helpers through
`streaming/_talk_audio.py`. Import those helpers instead of other test modules;
TLS fixture registration stays explicit in each consumer. The streaming test
package registers assertion rewriting for both helper modules.
