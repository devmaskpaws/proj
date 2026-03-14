# Vulnerable Dockerfile for testing
FROM ubuntu:16.04

# Install packages
RUN apt-get update && apt-get install -y nginx

# Set environment variables with hardcoded secrets
ENV DB_PASSWORD=secret123
ENV API_KEY=sk-1234567890abcdef

# Copy application files
COPY . /var/www/html

# Expose multiple ports including service ports
EXPOSE 80 22 3306

# Run as root (default)
CMD ["nginx", "-g", "daemon off;"]
