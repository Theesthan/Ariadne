#!/usr/bin/env bash
cat >/dev/null   # consume hook JSON from stdin
if command -v pytest >/dev/null 2>&1 && [ -d backend/tests ]; then
  ( cd backend && pytest -q >/tmp/ariadne_pytest.log 2>&1 \
      && echo "[hook] backend tests: PASS" \
      || echo "[hook] backend tests: FAIL — see /tmp/ariadne_pytest.log" )
fi
exit 0
