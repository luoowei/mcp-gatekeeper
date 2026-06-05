FROM node:20-alpine
WORKDIR /app
COPY package.json ./
COPY src/ ./src/
COPY bin/ ./bin/
EXPOSE 9300
ENTRYPOINT ["node", "bin/mcp-gatekeeper.js"]
CMD ["--config", "/etc/mcp-gatekeeper/config.json"]
