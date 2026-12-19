# A standalone Samba server with one user (alice), one writable share (data) and a DFS root (dfs) whose `link`
# points to the data share.
FROM alpine:3.21

RUN apk add --no-cache samba samba-client \
    && adduser -D -H -s /sbin/nologin alice \
    && printf 'Wonderland-2026\nWonderland-2026\n' | smbpasswd -a -s alice \
    && mkdir -p /share /dfsroot \
    && chown alice:alice /share \
    && ln -s 'msdfs:localhost\data' /dfsroot/link

COPY smb.conf /etc/samba/smb.conf

EXPOSE 445
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]
