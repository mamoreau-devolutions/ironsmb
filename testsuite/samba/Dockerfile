# A standalone Samba server with one user (alice) and one writable share (data).
FROM alpine:3.21

RUN apk add --no-cache samba samba-client \
    && adduser -D -H -s /sbin/nologin alice \
    && printf 'Wonderland-2026\nWonderland-2026\n' | smbpasswd -a -s alice \
    && mkdir -p /share \
    && chown alice:alice /share

COPY smb.conf /etc/samba/smb.conf

EXPOSE 445
CMD ["smbd", "--foreground", "--no-process-group", "--debug-stdout"]
