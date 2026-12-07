
# Test Dockerfile with intentional security weaknesses

FROM ubuntu:22.04

# Running as root (no USER instruction)

WORKDIR /app

# Install packages without cleanup
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    net-tools \
    sudo

# Copy application files
COPY . .

# Expose application port
EXPOSE 22
EXPOSE 80
EXPOSE 8080

# No HEALTHCHECK instruction

CMD ["bash"]
