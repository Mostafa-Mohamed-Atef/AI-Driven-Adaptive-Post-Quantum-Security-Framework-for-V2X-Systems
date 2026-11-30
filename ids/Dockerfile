# IDS service — build from the repository root: docker build -f ids/Dockerfile .
FROM python:3.11-slim

WORKDIR /app

COPY ids/requirements.txt /app/ids/requirements.txt
RUN pip install --no-cache-dir -r /app/ids/requirements.txt

COPY ids /app/ids

EXPOSE 5010 5011/udp

CMD ["python", "-m", "ids.service"]
