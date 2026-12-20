FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 valet \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin valet \
    && mkdir -p /etc/valet /var/lib/valet /run/valet \
    && chown -R valet:valet /var/lib/valet /run/valet \
    && chmod 0700 /var/lib/valet \
    && chmod 0750 /run/valet

WORKDIR /app
COPY pyproject.toml README.md /app/
COPY src /app/src

RUN pip install --no-cache-dir .

USER valet

ENTRYPOINT ["valetd"]
CMD ["--config", "/etc/valet/daemon.yaml", "--host", "0.0.0.0", "--port", "8443"]
