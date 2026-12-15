FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN apt-get update && apt-get install -y --no-install-recommends age && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY agent_connector /app/agent_connector
USER 65532:65532
EXPOSE 8080
CMD ["python", "-m", "agent_connector", "serve", "--config", "/data/config.json", "--db", "/data/relay.sqlite3", "--admin-hash-file", "/data/admin.sha256", "--bind", "0.0.0.0", "--port", "8080"]
