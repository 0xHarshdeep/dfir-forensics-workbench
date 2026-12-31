.PHONY: test demo serve

test:
	python -m pytest -q

demo:
	python -m dfir --case cases/demo init
	python -m dfir --case cases/demo extract
	python -m dfir --case cases/demo timeline
	python -m dfir --case cases/demo yara
	python -m dfir --case cases/demo strings
	python -m dfir --case cases/demo report
	python -m dfir --case cases/demo verify

serve:
	python dashboard/app.py
