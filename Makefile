PREFIX ?= /usr
DESTDIR ?=
VERSION := 0.4.0

.PHONY: all test install uninstall deb clean
all:
	@echo "willitboot $(VERSION) - run 'make test', 'make install' or 'make deb'"

test:
	python3 -m unittest discover -s tests -v

install:
	install -D -m 0755 willitboot.py $(DESTDIR)$(PREFIX)/bin/willitboot
	install -D -m 0644 man/willitboot.1 $(DESTDIR)$(PREFIX)/share/man/man1/willitboot.1
	install -D -m 0644 README.md $(DESTDIR)$(PREFIX)/share/doc/willitboot/README.md

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/willitboot
	rm -f $(DESTDIR)$(PREFIX)/share/man/man1/willitboot.1
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/willitboot

deb:
	bash packaging/build-deb.sh

clean:
	rm -rf dist build __pycache__ tests/__pycache__
