FROM php:8.3-cli
RUN docker-php-ext-install pdo_mysql
WORKDIR /app
COPY compat.php /app/compat.php
ENTRYPOINT ["php", "-d", "memory_limit=512M", "/app/compat.php"]
