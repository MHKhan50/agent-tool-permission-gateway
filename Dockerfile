FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
RUN useradd --create-home appuser
COPY . .
RUN pip install --no-cache-dir .
ENTRYPOINT ["toolgate"]
USER appuser
CMD ["--help"]
