# First, specify the Node.js version using the official Apify Node.js base image.
FROM apify/actor-node:20

# Copy only package.json and package-lock.json to check cache before copying other files.
COPY package*.json ./

# Install npm packages, skip optional and development dependencies.
RUN npm --quiet set progress=false \
    && npm install --omit=dev --audit=false

# Copy all source files into the container.
COPY . ./

# Run the image.
CMD ["npm", "start"]
