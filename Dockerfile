# APK Security Analyzer - self-contained static analysis stack
# Java (jadx/apktool/apksigner) + Python (FastAPI) + Android build tools (aapt)
FROM eclipse-temurin:17-jre-jammy

ARG JADX_VERSION=1.5.0
ARG APKTOOL_VERSION=2.9.3

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        python3 python3-pip aapt apksigner unzip curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" \
 && unzip -q /tmp/jadx.zip -d /opt/jadx \
 && printf '#!/bin/sh\nexec /opt/jadx/bin/jadx "$@"\n' > /usr/local/bin/jadx \
 && chmod +x /usr/local/bin/jadx \
 && rm /tmp/jadx.zip \
 && curl -fsSL -o /usr/local/bin/apktool.jar \
      "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
 && printf '#!/bin/sh\nexec java -jar /usr/local/bin/apktool.jar "$@"\n' > /usr/local/bin/apktool \
 && chmod +x /usr/local/bin/apktool

WORKDIR /app
COPY requirements.txt .
RUN pip3 install --no-cache-dir -r requirements.txt
COPY . .

RUN mkdir -p /data
ENV DATA_DIR=/data \
    JAVA_MAX_HEAP=1024m \
    TOOL_TIMEOUT_MIN=30 \
    MAX_UPLOAD_MB=300 \
    RETENTION_HOURS=24

EXPOSE 10000
# Render injects $PORT; default 10000 locally
CMD ["sh", "-c", "uvicorn main:app --host 0.0.0.0 --port ${PORT:-10000}"]
