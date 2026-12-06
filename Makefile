.DEFAULT_GOAL := help
.PHONY: help gate test test-py test-js test-shell test-serial build install uninstall
help:
	@just --list --unsorted
gate:
	just gate
test:
	just test $(ARGS)
test-py:
	just test-py $(ARGS)
test-js:
	just test-js
test-shell:
	just test-shell
test-serial:
	just test -n 0 $(ARGS)
build:
	just build $(ARGS)
install:
	/usr/bin/python3 -I install.py install $(ARGS)
uninstall:
	/usr/bin/python3 -I install.py uninstall
