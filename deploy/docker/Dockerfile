# siem-with-llm service image. The LLM server is not included: point SIEM_WITH_LLM_URL at yours.
# Build from the repository root: docker build -f deploy/docker/Dockerfile -t siem-with-llm .
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

COPY pyproject.toml README.md LICENSE /tmp/pkg/
COPY src /tmp/pkg/src
RUN pip install --no-cache-dir /tmp/pkg && rm -rf /tmp/pkg

COPY question_packs /app/question_packs
COPY mappings /app/mappings
COPY deploy/docker/config.yaml /app/config.yaml

RUN useradd --system --uid 10001 --home-dir /data --no-create-home siem \
    && mkdir /data && chown siem:siem /data
USER siem
WORKDIR /data
VOLUME /data
EXPOSE 8787

ENTRYPOINT ["siem-with-llm"]
CMD ["serve", "--config", "/app/config.yaml"]
