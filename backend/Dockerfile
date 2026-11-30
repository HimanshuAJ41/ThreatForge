FROM python:3.11-slim

WORKDIR /app

# Install system deps for yara-python and pefile
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libssl-dev \
    libmagic1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 5000

CMD ["python", "-m", "flask", "run", "--host=0.0.0.0", "--port=5000"]
