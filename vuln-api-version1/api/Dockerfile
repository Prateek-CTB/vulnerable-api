FROM node:18-alpine

WORKDIR /usr/src/app

# Copy only package.json if package-lock.json does not exist
COPY package.json ./

# Install dependencies (omit dev if needed)
RUN npm install --omit=dev

# Copy the rest of the app
COPY . .

# Expose port from environment variable
EXPOSE 3000

# Start the app
CMD ["node", "index.js"]

