.PHONY: check fmt test cleanup-check

check:
	bash scripts/run_assessments.sh static

fmt:
	terraform fmt -recursive terraform

test:
	python3 -m pytest -q

cleanup-check:
	bash scripts/check_lab_cleanup.sh
