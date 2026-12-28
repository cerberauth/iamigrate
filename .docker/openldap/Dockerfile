FROM alpine:3.25

RUN apk add --no-cache openldap openldap-back-mdb openldap-passwd-argon2 openldap-passwd-pbkdf2 openldap-clients openssl

# A certificate authority and server certificate of this image only, for the
# ldaps:// and StartTLS tests: the test reads ca.crt out of the container.
RUN mkdir -p /etc/ldap-tls /var/lib/openldap/iamigrate /run/openldap && cd /etc/ldap-tls \
    && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=iamigrate test CA" -keyout ca.key -out ca.crt 2>/dev/null \
    && openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null \
    && printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > san.ext \
    && openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -extfile san.ext -out server.crt 2>/dev/null

COPY slapd.conf seed.sh /etc/iamigrate/

CMD ["sh", "/etc/iamigrate/seed.sh"]
