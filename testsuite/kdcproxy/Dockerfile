# A KDC proxy ([MS-KKDCP]) for the IRONSMB.TEST realm of the dc service: FreeIPA's kdcproxy under gunicorn,
# over HTTPS with a certificate for localhost issued by a CA made here (/certs/ca.pem, which the tests trust).
FROM python:3.13-alpine

RUN apk add --no-cache openssl \
    && pip install --no-cache-dir kdcproxy gunicorn setuptools

RUN mkdir /certs && cd /certs \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout ca.key -out ca.pem \
        -subj "/CN=ironsmb test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
    && openssl req -newkey rsa:2048 -nodes -keyout proxy.key -out proxy.csr -subj "/CN=localhost" \
    && printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > ext.cnf \
    && openssl x509 -req -days 30 -in proxy.csr -CA ca.pem -CAkey ca.key -CAcreateserial -extfile ext.cnf \
        -out proxy.pem \
    && chmod 644 /certs/*

COPY kdcproxy.conf /etc/kdcproxy.conf
ENV KDCPROXY_CONFIG=/etc/kdcproxy.conf

EXPOSE 8443
CMD ["gunicorn", "--bind", "0.0.0.0:8443", "--certfile", "/certs/proxy.pem", "--keyfile", "/certs/proxy.key", \
     "--access-logfile", "-", "kdcproxy:application"]
