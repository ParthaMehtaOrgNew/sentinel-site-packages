FROM node:24-slim

WORKDIR /home/node

RUN mkdir -p /home/node/.openclaw \
    && chown -R node:node /home/node

COPY entrypoint.sh /entrypoint.sh
COPY verify_isolation.sh /verify_isolation.sh
RUN chmod +x /entrypoint.sh /verify_isolation.sh

USER node

ENTRYPOINT ["/entrypoint.sh"]
