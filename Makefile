SHELL := /bin/sh
PYTHON ?= python3
PRODUCT_TARGETS := build fmt lint typecheck unit integration acceptance property fuzz mutation security benchmark benchmark-smoke demo clean-verify verify
.PHONY: bootstrap handoff-check reference-test tooling-test reference-demo reference-mutation spec-check public-audit disk teardown $(PRODUCT_TARGETS)
bootstrap:
	sh scripts/bootstrap.sh
spec-check:
	$(PYTHON) scripts/check_spec_integrity.py
reference-test:
	$(PYTHON) scripts/evidence.py --category reference-contracts --timeout 60 -- $(PYTHON) -m unittest discover -s tests/reference -v
tooling-test:
	$(PYTHON) scripts/evidence.py --category tooling-tests --timeout 60 -- $(PYTHON) -m unittest discover -s tests/tooling -v
reference-demo:
	$(PYTHON) scripts/evidence.py --category reference-demo --timeout 60 -- $(PYTHON) -m reference.demo
reference-mutation:
	$(PYTHON) scripts/reference_mutation.py
public-audit:
	$(PYTHON) scripts/public_audit.py
disk:
	$(PYTHON) scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000
handoff-check: spec-check reference-test tooling-test reference-mutation reference-demo public-audit disk
$(PRODUCT_TARGETS):
	. ./scripts/env.sh; $(PYTHON) scripts/product_check.py $@
teardown:
	sh scripts/teardown.sh
