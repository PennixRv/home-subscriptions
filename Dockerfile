FROM metacubex/mihomo@sha256:c3ec7b830b131f79a588b1288ed987faefe3ffea27536c71080d5fa13753b089 AS mihomo
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

RUN apk add --no-cache ca-certificates python3 py3-yaml tzdata
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY --from=mihomo /mihomo /usr/local/bin/mihomo
COPY --chmod=0644 LICENSE publisher.py schedule.py state.py validation.py home-managed.js /app/
USER 1000:1000
CMD ["python3", "/app/schedule.py"]
