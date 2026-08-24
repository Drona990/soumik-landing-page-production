FROM node:20-alpine

# SQLite compile dependencies
RUN apk add --no-cache python3 make g++

WORKDIR /usr/src/app

COPY package*.json ./

RUN npm install --omit=dev

COPY . .

# Data folder create karna
RUN mkdir -p /usr/src/app/data

EXPOSE 3000

CMD ["node", "server.js"]