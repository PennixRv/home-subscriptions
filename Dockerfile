FROM metacubex/mihomo@sha256:c3ec7b830b131f79a588b1288ed987faefe3ffea27536c71080d5fa13753b089 AS mihomo
FROM metacubex/mihomo:v1.19.34@sha256:4c2495d705f152897a58eac410350f243835fd01ce2fe44949a571faa824d532 AS mihomo-source
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

RUN apk add --no-cache ca-certificates python3 py3-yaml tzdata
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY --from=mihomo /mihomo /usr/local/bin/mihomo
# Match SublinkPro v1.3.1's source transport without changing the validation core.
COPY --from=mihomo-source /mihomo /usr/local/bin/mihomo-source
COPY --chmod=0644 LICENSE publisher.py schedule.py download_guard.py source_fetch.py state.py validation.py qualification.py node_probe.py home-managed.js guarded-profile.js /app/
USER 1000:1000
CMD ["python3", "/app/schedule.py"]
