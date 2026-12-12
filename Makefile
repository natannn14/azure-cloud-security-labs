.PHONY: test audit-sample

test:
	python3 -m unittest discover -s tests -v

audit-sample:
	python3 scripts/audit_azure.py evidence/sample-role-assignments.json evidence/sample-nsgs.json evidence/sample-storage.json; test $$? -eq 1
