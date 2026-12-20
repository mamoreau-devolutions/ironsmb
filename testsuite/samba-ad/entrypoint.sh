#!/bin/sh
set -eu

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    rm -f /etc/samba/smb.conf
    samba-tool domain provision \
        --realm=IRONSMB.TEST \
        --domain=IRONSMB \
        --server-role=dc \
        --dns-backend=NONE \
        --host-name=dc \
        --adminpass='Administrator-2026' \
        --option='log level = 1'
    samba-tool user create alice 'Wonderland-2026'
    samba-tool user setexpiry alice --noexpiry
    mkdir -p /share
    chmod 1777 /share
    cat >> /etc/samba/smb.conf <<'CONF'

[data]
    path = /share
    read only = no
CONF
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
fi

exec samba --foreground --no-process-group --debug-stdout
