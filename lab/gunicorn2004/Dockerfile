FROM python:3.9-slim
RUN pip install --no-cache-dir gunicorn==20.0.4
WORKDIR /app
COPY app.py .
EXPOSE 8000
# sync worker is the one with the classic framing bugs
CMD ["gunicorn", "-b", "0.0.0.0:8000", "--workers", "2", "app:app"]
