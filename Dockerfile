FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY api/ /app/api/
COPY tests/ /app/tests/
COPY pytest.ini run_exploits.sh /app/
COPY findings/ /app/findings/
COPY SUMMARY.md README.md /app/

EXPOSE 5000 5001
CMD ["python", "api/app.py"]
