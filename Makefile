CC     ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Wformat=2
PYTHON ?= python3

libproxify.so: libproxify.c
	$(CC) $(CFLAGS) -shared -fPIC -o $@ $< -ldl -pthread

test: libproxify.so
	$(PYTHON) -m unittest discover -s tests -v

clean:
	rm -f libproxify.so
	rm -rf __pycache__ shim/__pycache__ tests/__pycache__

.PHONY: test clean
