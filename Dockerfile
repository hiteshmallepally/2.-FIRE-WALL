FROM node:24.14.1-alpine3.21
WORKDIR /app
COPY package.json tsconfig.json ./
COPY src ./src
COPY frontend ./frontend
EXPOSE 8080
USER node
CMD ["node", "src/api/server.ts"]
