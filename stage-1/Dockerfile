FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080 \
    DATA_DIR=/data
WORKDIR /srv
# No third-party dependencies: standard library only.
COPY app /srv/app
RUN mkdir -p /data
VOLUME /data
EXPOSE 8080
CMD ["python", "-m", "app.server"]
