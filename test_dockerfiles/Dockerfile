
FROM python:3.12

# Running as root is a security concern
USER root

WORKDIR /app

# Copying the entire project may expose unnecessary files
COPY . .

# Application port
EXPOSE 5000

CMD ["python", "app.py"]
