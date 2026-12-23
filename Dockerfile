# willitboot rescue-mode image.
#
# Check a host (or a mounted rescue rootfs) without installing anything:
#
#   docker run --rm -v /:/host:ro ghcr.io/shuvo-halder/willitboot --root /host
#
# The host root is mounted read-only; willitboot never modifies it in
# check mode. Checks that need host tools/systemd/efivars degrade to
# SKIP inside the container; filesystem/config checks (fstab, boot,
# ssh config, certs, ...) run against /host.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="willitboot" \
      org.opencontainers.image.description="Pre-reboot safety checker - will your server come back after reboot?" \
      org.opencontainers.image.source="https://github.com/shuvo-halder/willitboot" \
      org.opencontainers.image.licenses="MIT"

COPY willitboot.py /usr/local/bin/willitboot
RUN chmod 0755 /usr/local/bin/willitboot

ENTRYPOINT ["willitboot"]
CMD ["--help"]
