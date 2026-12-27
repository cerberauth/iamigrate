#!/bin/sh
# Seeds the directory, then runs slapd. Every user's password is "secretpw",
# each hashed another way.
set -eu

hash() {
    slappasswd -o module-path=/usr/lib/openldap ${2:+-o module-load=$2} -h "$1" -s secretpw
}

person() { # uid, password value
    printf 'dn: uid=%s,ou=people,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s User\nsn: User\ngivenName: %s\nmail: %s@example.org\n' "$1" "$1" "$1" "$1" "$1"
    if [ -n "$2" ]; then printf 'userPassword: %s\n' "$2"; fi
    printf '\n'
}

{
    printf 'dn: dc=example,dc=org\nobjectClass: dcObject\nobjectClass: organization\no: example\ndc: example\n\n'
    printf 'dn: cn=reader,dc=example,dc=org\nobjectClass: organizationalRole\nobjectClass: simpleSecurityObject\ncn: reader\nuserPassword: %s\n\n' "$(hash '{SSHA}')"
    for ou in people groups bulk; do
        printf 'dn: ou=%s,dc=example,dc=org\nobjectClass: organizationalUnit\nou: %s\n\n' "$ou" "$ou"
    done
    person ssha "$(hash '{SSHA}')"
    person pbkdf2 "$(hash '{PBKDF2-SHA256}' pw-pbkdf2.so)"
    person argon "$(hash '{ARGON2}' argon2.so)"
    person crypt '{CRYPT}$6$saltsalt$qFmFH.bQmmtXzyBY0s9v7Oicd2z4XSIecDzlB5KiA2/jctKu9YterLp8wwnSq.qc.eoxqOmSuNp2xS0ktL3nh/'
    person nopassword ''
    printf 'dn: cn=staff,ou=groups,dc=example,dc=org\nobjectClass: groupOfNames\ncn: staff\ndescription: Everyone\nmember: uid=ssha,ou=people,dc=example,dc=org\nmember: UID=pbkdf2, OU=people,DC=example,DC=org\n\n'
    printf 'dn: cn=devs,ou=groups,dc=example,dc=org\nobjectClass: posixGroup\ncn: devs\ngidNumber: 500\nmemberUid: argon\n\n'
    # More than one page of entries.
    i=0
    while [ "$i" -lt 600 ]; do
        printf 'dn: uid=bulk%s,ou=bulk,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: bulk%s\ncn: bulk\nsn: bulk\n\n' "$i" "$i"
        i=$((i + 1))
    done
} > /tmp/seed.ldif

rm -rf /var/lib/openldap/iamigrate/*
slapadd -f /etc/iamigrate/slapd.conf -l /tmp/seed.ldif
exec slapd -f /etc/iamigrate/slapd.conf -h "ldap://0.0.0.0:389 ldaps://0.0.0.0:636" -d 0
