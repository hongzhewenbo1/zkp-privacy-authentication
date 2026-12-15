PYTHON ?= python3

.PHONY: test bench report

test:
	$(PYTHON) -m unittest discover -s tests -v

bench:
	$(PYTHON) -m zkauth bench

report: bench
	cd report && latexmk -pdf -interaction=nonstopmode -halt-on-error main.tex
	cp report/main.pdf final-report.pdf
