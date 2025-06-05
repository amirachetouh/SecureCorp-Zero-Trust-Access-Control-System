FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
RUN mkdir -p logs && chown node:node logs
ENV HOST=0.0.0.0
USER node
CMD ["node", "src/index.js"]
