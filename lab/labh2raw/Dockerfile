FROM python:3.12-slim
RUN pip install --no-cache-dir hyperframe hpack
WORKDIR /app
COPY front.py .
EXPOSE 80
CMD ["python","-u","front.py"]
