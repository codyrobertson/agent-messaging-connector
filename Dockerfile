FROM python:3.12-slim
WORKDIR /app
COPY agent_connector /app/agent_connector
USER 65532:65532
EXPOSE 8080
CMD ["python", "-m", "agent_connector", "serve", "--config", "/data/config.json", "--db", "/data/relay.sqlite3", "--admin-hash-file", "/data/admin.sha256", "--bind", "0.0.0.0", "--port", "8080"]
