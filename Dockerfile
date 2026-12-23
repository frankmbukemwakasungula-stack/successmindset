
FROM php:8.3-apache

# Install PHP database extensions
RUN docker-php-ext-install mysqli pdo pdo_mysql

# Enable Apache rewrite
RUN a2enmod rewrite

WORKDIR /var/www/html

# Copy frontend files
COPY frontend/ /var/www/html/
COPY admin/ /var/www/html/

# Copy PHP backend
COPY backend/ /var/www/html/backend/
COPY admin/ /var/www/html/admin/

# Create logs directory
RUN mkdir -p /var/www/html/logs

# Configure startup
COPY start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/start.sh

EXPOSE 8080

CMD ["/usr/local/bin/start.sh"]