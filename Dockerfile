FROM python:3.13.5-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /opt/arocon
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --only-binary=:all: -r requirements.txt
COPY src ./src
COPY historical_protocol_v2 ./historical_protocol_v2
COPY data ./data
COPY verify.py SHA256_MANIFEST.json README.md CONTROL_SPECIFICATION.md .gitignore .dockerignore Dockerfile compose.yaml requirements.txt ./
USER 65532:65532
ENTRYPOINT ["python", "verify.py"]
