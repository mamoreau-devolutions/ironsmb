# A Samba Active Directory domain controller (realm IRONSMB.TEST, host dc) with one user (alice) and one
# writable share (data), for the Kerberos tests. The domain is provisioned when the container starts: writing
# the NT ACLs of the sysvol share needs privileges that `docker build` does not have.
FROM alpine:3.21

RUN apk add --no-cache samba-dc samba-client krb5

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 88 445
CMD ["/entrypoint.sh"]
