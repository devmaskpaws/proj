FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
	PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt && pip install --no-cache-dir fastapi==0.114.2 uvicorn==0.30.6 pydantic==2.9.2

COPY . /app

EXPOSE 8000

CMD ["uvicorn", "sast_yaml_rules.web.backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
