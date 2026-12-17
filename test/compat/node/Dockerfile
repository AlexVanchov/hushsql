FROM node:25-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY compat.js ./
ENTRYPOINT ["node", "/app/compat.js"]
