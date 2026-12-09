FROM node:22-alpine

RUN apk add --no-cache su-exec

WORKDIR /srv/node

COPY docker/node-entrypoint.sh /usr/local/bin/node-entrypoint
RUN chmod 0755 /usr/local/bin/node-entrypoint

COPY node/server.js node/store.js node/admin-page.js /srv/node/
COPY admin.html /srv/node/admin.html

ENV NODE_ENV=production

ENTRYPOINT ["/usr/local/bin/node-entrypoint"]
CMD ["node", "server.js"]
