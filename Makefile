PREFIX ?= /usr
DESTDIR ?=
VERSION := 0.6.0

.PHONY: all test install uninstall deb clean
all:
	@echo "willitboot $(VERSION) - run 'make test', 'make install' or 'make deb'"

test:
	python3 -m unittest discover -s tests -v

install:
	install -D -m 0755 willitboot.py $(DESTDIR)$(PREFIX)/bin/willitboot
	install -D -m 0644 man/willitboot.1 $(DESTDIR)$(PREFIX)/share/man/man1/willitboot.1
	install -D -m 0644 README.md $(DESTDIR)$(PREFIX)/share/doc/willitboot/README.md
	install -D -m 0644 packaging/willitboot.conf.example $(DESTDIR)$(PREFIX)/share/doc/willitboot/willitboot.conf.example
	install -D -m 0644 completions/willitboot.bash $(DESTDIR)$(PREFIX)/share/bash-completion/completions/willitboot
	install -D -m 0644 completions/_willitboot $(DESTDIR)$(PREFIX)/share/zsh/site-functions/_willitboot

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/willitboot
	rm -f $(DESTDIR)$(PREFIX)/share/man/man1/willitboot.1
	rm -rf $(DESTDIR)$(PREFIX)/share/doc/willitboot
	rm -f $(DESTDIR)$(PREFIX)/share/bash-completion/completions/willitboot
	rm -f $(DESTDIR)$(PREFIX)/share/zsh/site-functions/_willitboot

deb:
	bash packaging/build-deb.sh

clean:
	rm -rf dist build __pycache__ tests/__pycache__
