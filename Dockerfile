FROM node:22-alpine AS console-css
WORKDIR /build
RUN npm install --no-save --ignore-scripts tailwindcss@3.4.17
COPY dashboard/admin.html ./admin.html
RUN printf '@tailwind base;\n@tailwind components;\n@tailwind utilities;\n' > input.css \
    && ./node_modules/.bin/tailwindcss -i input.css --content admin.html -o console.css --minify

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --shell /usr/sbin/nologin soc

COPY . .
COPY --from=console-css /build/console.css /app/dashboard/console.css
RUN mkdir -p /data && chown -R soc:soc /app /data

USER soc

ENV SOC_DB_PATH=/data/soc_automation.db

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready', timeout=3)"

CMD ["uvicorn", "soc_automation.api:app", "--host", "0.0.0.0", "--port", "8000"]
