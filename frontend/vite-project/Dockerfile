# Build stage (runs natively on host arch to produce arch-independent static assets)
FROM --platform=$BUILDPLATFORM node:26-alpine AS builder

WORKDIR /app

# Copy package files
COPY package*.json ./

# Install dependencies
RUN npm ci

# Copy source code
COPY . .

# Build the app
RUN npm run build

# Production stage (non-root)
FROM nginxinc/nginx-unprivileged:1.27-alpine

# Copy built files
COPY --from=builder /app/dist /usr/share/nginx/html

# Copy custom nginx config
COPY nginx.conf /etc/nginx/conf.d/default.conf

# Expose non-privileged port
EXPOSE 8080

CMD ["nginx", "-g", "daemon off;"]
