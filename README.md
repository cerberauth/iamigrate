# iamigrate

A vendor-neutral CLI for migrating CIAM identities between providers. Export users into a canonical format, validate them against your target, and import them in — no vendor lock-in on the format in between.

## Install

**Homebrew**

```sh
brew install cerberauth/tap/iamigrate
```

**Docker**

```sh
docker run --rm ghcr.io/cerberauth/iamigrate --help
```

**Linux packages** (deb/rpm/apk/archlinux) and **Scoop**, **WinGet**, **Chocolatey** on Windows are also available. Or grab a prebuilt binary from the [releases page](https://github.com/cerberauth/iamigrate/releases).

See the [installation guide](https://www.cerberauth.com/docs/iamigrate/) for the full list of options.

## Quick start

```sh
# Generate synthetic test data + a cleartext answer key for login verification
iamigrate testdata generate --count 1000 --hash bcrypt:cost=10 --mfa totp:rate=0.3 --out ./fixtures/

# Dry-run against your target's capabilities, no network calls
iamigrate validate --in ./fixtures/users.cmf.jsonl.gz --target auth0

# Import into a disposable Auth0 tenant
export AUTH0_DOMAIN=your-tenant.us.auth0.com
export AUTH0_TOKEN=...
iamigrate import auth0 --in ./fixtures/users.cmf.jsonl.gz --connection-id con_xxx
```

## Files and URIs

Every file path iamigrate takes or produces (`--in`, `--out`, `--mapping`, `--hooks`, `--passwords-out`, a job's work files) is a local path, a `file://` URI, or a URI of a registered storage scheme. No scheme is assumed: an unknown one is an error that lists the registered ones.

| Scheme | Access |
| --- | --- |
| path, `file://` | read and write; a write goes to a temporary file renamed once complete |
| `https://` | read-only |
| `s3://bucket/key` | Amazon S3 and S3-compatible stores (MinIO, R2, Ceph, ...) |
| `gs://bucket/key` | Google Cloud Storage |
| `azblob://container/key` | Azure Blob Storage |
| `sftp://user@host/path` | SSH servers; the file is written under a temporary name and renamed once complete |

- A write becomes visible only once complete, so a failed run never leaves a truncated file.
- A sibling file is found next to the one given: `--in s3://bucket/exports/users.cmf.jsonl.gz` reads `s3://bucket/exports/organizations.cmf.jsonl` too.
- A wildcard in the last path element (`--in 'users-*.cmf.jsonl.gz'`, or a flat-file `--in 'users-*.csv.gz'`) reads every match, in lexical order, as one file.
- `export` records the SHA-256 of each file it writes in `manifest.json`; `validate` and `import` refuse a file that no longer matches it.
- `s3://` takes its credentials from the AWS SDK's default chain (environment, shared config, IRSA, instance profile). Options go in the query string: `region`, `endpoint` and `use_path_style=true` for an S3-compatible store, and `ssetype` (`AES256`, `aws:kms`) with `kmskeyid` for server-side encryption. Large files are uploaded in parts.
- `gs://` takes Application Default Credentials (environment, Workload Identity, metadata server). `kms_key=projects/P/locations/L/keyRings/R/cryptoKeys/K` in the query string encrypts written objects with a customer-managed key. Large files are uploaded in resumable chunks.
- `azblob://` takes its credentials from `DefaultAzureCredential` (environment, workload identity, managed identity, Azure CLI); `storage_account=` in the query string names the account. `encryption_scope=` encrypts written blobs with that scope, and `$AZURE_STORAGE_CPK` (the base64 of a 256-bit key) with a customer-provided key. Large files are uploaded as staged blocks.
- `sftp://user@host[:port]/path` checks the server's host key against a `known_hosts` file (`known_hosts=<file>`, `$IAMIGRATE_SFTP_KNOWN_HOSTS`, else `~/.ssh/known_hosts`) and refuses a host it doesn't list: there is no trust on first use. It authenticates with `identity_file=<private key>` (passphrase in `$IAMIGRATE_SFTP_KEY_PASSPHRASE`), else the SSH agent, else `$IAMIGRATE_SFTP_PASSWORD`.
- A URI never carries a credential: a password in it, or a signed query string, is rejected. Credentials come from the provider's standard credential chain.

## Secret references

Wherever iamigrate takes a credential, it also takes a reference `<scheme>://...`, resolved when the credential is used: the Auth0, Azure AD B2C and Firebase tokens and client secrets, Keycloak's `--password` and `--client-secret`, Firebase's `--service-account` (a reference to the key's JSON) and `--hash-signer-key`, the AWS keys of Cognito, a SQL `--dsn`, the age `--identity`, the SFTP password and key, and a webhook handler's `secret_ref` in `hooks.yaml`. The values of the environment variables and files that `hooks.yaml` names (`secret_env`, `secret_file`) can be references too.

| Scheme | Resolves to |
| --- | --- |
| `env://NAME` | the environment variable `NAME` |
| `file:///path` | the content of the file, without its trailing newline (a mounted Kubernetes secret) |
| `vault://<mount>/<path>[#key]` | a secret of HashiCorp Vault or OpenBao |
| `awssm://<name or ARN>[?stage=...\|version=...][#key]` | a secret of AWS Secrets Manager |
| `awsssm://<name>[#key]` | a SecureString (or String) parameter of AWS Systems Manager Parameter Store |
| `gcpsm://projects/<project>/secrets/<name>[/versions/<version>][#key]` | a secret of Google Cloud Secret Manager |
| `azkv://<vault>/<name>[/<version>][#key]` | a secret of Azure Key Vault |

- `vault://secret/data/iamigrate#auth0_token` reads a KV v2 secret (the path names `data/`), `vault://kv/iamigrate#key` a KV v1 one, and `vault://database/creds/readonly#password` a dynamic secret, renewed shortly before its lease expires and read again when it can't be. `#key` selects a key of the secret's data, and may be left out when it holds only one. The address is `$VAULT_ADDR` (or `$BAO_ADDR`), the namespace `$VAULT_NAMESPACE`, a CA bundle `$VAULT_CACERT`. It authenticates with `$VAULT_TOKEN`, else AppRole (`$VAULT_ROLE_ID` and `$VAULT_SECRET_ID`, mount `$VAULT_APPROLE_MOUNT`), else Kubernetes (`$VAULT_K8S_ROLE`, mount `$VAULT_K8S_MOUNT`, token read from `$VAULT_K8S_JWT_FILE`), else `~/.vault-token`; a login is repeated when Vault refuses the token.
- `awssm://iamigrate/prod#auth0_token` reads a key of a JSON secret; `?stage=AWSPREVIOUS` or `?version=<id>` picks a version (the current one without). `awsssm:///iamigrate/auth0_token` reads the parameter `/iamigrate/auth0_token` (a flat name is `awsssm://name`), decrypted. Credentials and the region come from the AWS SDK's default chain, `?region=` overrides the region (an ARN names its own), and `$AWS_ENDPOINT_URL_SECRETS_MANAGER` / `$AWS_ENDPOINT_URL_SSM` / `$AWS_ENDPOINT_URL` reach an emulator.
- `gcpsm://projects/acme/secrets/iamigrate/versions/latest#auth0_token` reads a key of a JSON secret; the version is a number or `latest`, and defaults to `latest`. Credentials are Application Default Credentials, and the account needs `roles/secretmanager.secretAccessor`. There is no official emulator: the tests run the real client against the API's recorded responses.
- `azkv://acme-vault/iamigrate-auth0-token` reads the current version of a secret, `azkv://acme-vault/iamigrate-auth0-token/<version>` a pinned one, and `#key` selects a key of a JSON secret. The vault is its name, or its host name for a sovereign cloud. Credentials come from `DefaultAzureCredential`, and the identity needs the "get" permission on secrets (Key Vault Secrets User). There is no official emulator: the tests run the real client against the API's recorded responses, and against the Lowkey Vault emulator.
- A value that is not a reference is a literal. A reference of an unregistered scheme is an error listing the registered ones; a SQL `--dsn` is a URL itself (`postgres://...`), so only a reference of a registered scheme is resolved.
- A resolved value is cached for the life of the process. When the service refuses a credential that came from a reference (a 401 on a token, a rejected client secret), it is fetched again and the call retried once, so a rotated secret needs no restart.
- A job stores the reference, never the resolved value, and values are never logged.

## Encrypting files

CMF files hold password hashes and MFA factors, and `set-passwords` and `testdata generate` write cleartext passwords and an answer key. Every command that writes them takes `--encrypt age:<recipient>` (repeatable; an `age1...` or post-quantum `age1pq1...` key, or an SSH public key). It applies to the CMF files, the passwords file, the answer key and the reports. Encryption is streaming, after gzip: compress, then encrypt.

```sh
age-keygen -o key.txt            # prints the public key: age1...
iamigrate export --source flatfile --in users.csv --out s3://bucket/exports/ --encrypt age:age1...
iamigrate validate --target auth0 --in s3://bucket/exports/users.cmf.jsonl.gz --identity key.txt
```

- Whether a file is encrypted is told by its header, as gzip is: commands that read files take `--identity <file>` (repeatable; `AGE-SECRET-KEY-1...` lines, or an SSH private key) and decrypt on the fly. A file encrypted to several recipients is read by any one of them.
- Writing `passwords.csv` or the answer key to a remote URI without `--encrypt` is refused unless `--allow-plaintext` is given.
- `job create --encrypt` records the recipients with the job, never a private key, so every step encrypts its outputs the same way; `job run --identity` supplies the key to read them.
- `manifest.json` records the SHA-256 of each file as it was before encryption, and is not encrypted itself.
- A cloud KMS key can be a recipient too, next to age ones (a break-glass key, say): the file gets a random data key, which the KMS wraps and the file's header stores, so the key material never leaves it and rotation, access policies and audit logs stay there. Reading needs no flag, only access to the key. The wrap is bound, through the KMS encryption context, to the role of the file (`users`, `passwords`, `report`, ...) and to the job that wrote it.
  - `--encrypt awskms://<key ID, alias or ARN>[?region=eu-west-1]`: AWS KMS, credentials from the AWS SDK's default chain (`$AWS_ENDPOINT_URL_KMS` reaches an emulator). Needs `kms:Encrypt` to write and `kms:Decrypt` to read. To check it against a real account: `iamigrate testdata generate --count 5 --hash bcrypt:cost=4 --out ./kms-check --encrypt awskms://alias/<your alias>`, then `iamigrate validate --target kratos --in ./kms-check/users.cmf.jsonl.gz`.
  - `--encrypt gcpkms://projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`: Google Cloud KMS, with Application Default Credentials. The wrap is bound to the role and job as additional authenticated data. Needs `roles/cloudkms.cryptoKeyEncrypter` to write and `roles/cloudkms.cryptoKeyDecrypter` to read. There is no official emulator: the tests run the real client against a fake endpoint, and a real project is checked with `iamigrate testdata generate --count 5 --hash bcrypt:cost=4 --out ./kms-check --encrypt gcpkms://<key>`, then `iamigrate validate --target kratos --in ./kms-check/users.cmf.jsonl.gz`.
  - `--encrypt azurekeyvault://<vault>/<key>[/<version>]`: Azure Key Vault, with `DefaultAzureCredential`. The key must be an RSA key allowing `wrapKey` and `unwrapKey`; the data key is wrapped with RSA-OAEP-256. Key Vault's RSA wrap takes no associated data, so the binding to the role and job is made on the client: the wrapped payload carries the digest of that context, and an unwrap under another one is refused. Tested against the Lowkey Vault emulator (`.docker/lowkey-vault`); a real vault is checked with `iamigrate testdata generate --count 5 --hash bcrypt:cost=4 --out ./kms-check --encrypt azurekeyvault://<vault>/<key>`, then `iamigrate validate --target kratos --in ./kms-check/users.cmf.jsonl.gz`.
- To rotate the recipients of an existing file, re-encrypt it with the [age](https://age-encryption.org) CLI, then export or copy it again: `age -d -i old-key.txt users.cmf.jsonl.gz | age -r <new recipient> -o users.cmf.jsonl.gz.new`, and replace the file.

## Importing users without their passwords

If you don't have the password hashes (yet) but the target needs a credential, give each user a unique random password in a copy of the CMF file:

```sh
iamigrate set-passwords --in ./export/users.cmf.jsonl.gz --out ./export/users-with-passwords.cmf.jsonl.gz \
  --hash bcrypt:cost=10 --passwords-out ./passwords.csv
```

A password no target can be given (`portable: false`, such as a hash in a format the source can't carry) isn't a `validate` problem: it counts the users concerned, and `import` creates them without it and lists them in `requires_password_reset`.

## Linked identities

A CMF user's own fields are their primary identity. `linked_identities` (CMF 1.1; 1.0 files are still read) lists the other ways they sign in to the same account: `local` ones, with their own identifiers and password, and `federated` ones, naming a `provider` and the person's `subject` there.

```json
"linked_identities": [
  {"kind": "local", "source_id": "auth0|abc", "emails": [{"value": "b@example.com", "verified": true}], "password": {"algorithm": "bcrypt", "hash": {"value": "$2b$10$...", "encoding": "utf8"}, "portable": true}},
  {"kind": "federated", "provider": "google-oauth2", "subject": "1234567890"}
]
```

`testdata generate --linked local:rate=0.2 --linked federated:rate=0.3` gives some users of a fixture such identities.

### Importing linked identities into Auth0

Auth0 keeps several database credentials on one account by linking users. `import auth0` imports each `local` linked identity as a database user of its own (it needs an email), its `user_id` derived from the account's, then links it into the account, so either password signs in to the same profile. Running the import again doesn't link twice, `diff auth0` checks the links, and `rollback auth0` unlinks and deletes them.

A `federated` identity can't be created: Auth0 only makes that user at its first social login. The report lists them in `pending_links`, and each account names its own in `app_metadata.iamigrate_pending_links`. A post-login Action can then, on a social or enterprise login, find the database user whose hint names that connection and the person's ID there, and link the two with `POST /api/v2/users/{id}/identities`.

### Social and enterprise logins

Without its link, a user's first social login on the target creates a second account. Name the target's identity provider for each of the source's in `mapping.yaml`, and `import kratos`, `keycloak`, `cognito` or `firebase` attaches each `federated` linked identity to its user:

```yaml
providers:
  google-oauth2: google   # the source's name: the target's ID or alias
```

A provider is never guessed: an identity whose provider isn't listed is reported in the import report's `pending_links`. Keycloak and Cognito providers are checked to exist before any user is imported; Firebase takes OAuth providers only; Cognito links at most five to a user. Exports from Kratos, Keycloak realm files and Firebase list social logins as linked identities too.

### Second credentials on other targets

Ory Kratos, Keycloak, Cognito and Firebase can't attach a second password to an account. When the file has `local` linked identities, say what becomes of them; nothing is assumed, and both `validate` and `import` stop until you do, naming the users. Auth0 ignores the strategy, as it links them.

```yaml
# mapping.yaml
strategies:
  identity.linked: {strategy: primary_password}
```

- `primary_password`: the account keeps its own password, and takes over the linked identity's username, email or phone where it has none. With [`identity.secondary`](#several-emails-and-phones) set, it takes over every email and phone, which that strategy then keeps as logins, moves or drops. The others are listed in the report's `dropped_identifiers`, and the users whose linked password stops working in `requires_password_reset` and `linked_password_resets`.
- `split`: each linked identity is imported as a user of its own, with its password, a target ID derived from the account's, and `app_metadata.linked_to` naming the account, to merge them later. `rollback` with the import report deletes these users too.

### Keeping passwords a target can't import

`lazy` leaves a password to be checked at the user's first sign-in instead of asking for a reset, on Ory Kratos, Auth0 and Cognito (Keycloak would need a Java provider and Firebase has no hook, so both refuse it):

```yaml
# mapping.yaml
strategies:
  hash.translate: {strategy: lazy}   # hash algorithms the target can't import
  identity.linked: {strategy: lazy}  # linked identities' own passwords
```

To keep signing in with a linked identity's own email or phone, set `identity.secondary: {strategy: identifier}` too, on a target that can.

`import` writes those accounts to `verifiers.jsonl` (`--verifiers`), which holds password hashes: keep it as secret as the users file, or `--encrypt` it. Serve it to the target's login hook over TLS:

```sh
export IAMIGRATE_VERIFIER_TOKEN=$(openssl rand -hex 32)
iamigrate verifier serve --table ./export/verifiers.jsonl --migrated ./migrated.jsonl
```

- **Ory Kratos** imports the users without a password and asks its password migration web hook at first sign-in, then keeps the password:

  ```yaml
  # kratos.yml
  selfservice:
    methods:
      password:
        config:
          migrate_hook:
            enabled: true
            config:
              url: https://verifier.example.com/kratos
              method: POST
              auth: {type: api_key, config: {in: header, name: Authorization, value: "Bearer <token>"}}
  ```

- **Auth0** only asks for users it doesn't have, so those are not imported (the report lists them as `MIGRATES_AT_SIGN_IN`): give the database connection a custom database with **Import Users to Auth0** on, and this login script:

  ```js
  async function login(email, password, callback) {
    const res = await fetch('https://verifier.example.com/auth0', {
      method: 'POST',
      headers: {Authorization: `Bearer ${configuration.VERIFIER_TOKEN}`, 'Content-Type': 'application/json'},
      body: JSON.stringify({email, password}),
    });
    if (res.status === 401) return callback(new WrongUsernameOrPasswordError(email));
    if (!res.ok) return callback(new Error(`verifier: ${res.status}`));
    return callback(null, await res.json());
  }
  ```

- **Cognito** likewise only asks for users it doesn't have. In a user migration Lambda trigger:

  ```js
  export const handler = async (event) => {
    const res = await fetch('https://verifier.example.com/cognito', {
      method: 'POST',
      headers: {Authorization: `Bearer ${process.env.VERIFIER_TOKEN}`, 'Content-Type': 'application/json'},
      body: JSON.stringify({userName: event.userName, password: event.request.password}),
    });
    if (!res.ok) throw new Error('Bad password');
    Object.assign(event.response, await res.json());
    return event;
  };
  ```

To retire the verifier, `iamigrate verifier pending --table ./export/verifiers.jsonl --migrated ./migrated.jsonl` lists the accounts that haven't signed in yet: have them reset their password, then remove the hook.

## Several emails and phones

Auth0, Cognito, Keycloak and Firebase log a user in with one email and one phone at most. When a user has more, `validate` asks what becomes of the others, with no default:

```yaml
# mapping.yaml
strategies:
  identity.secondary: {strategy: metadata}
```

- `identifier`: keep them as logins. Ory Kratos can, with an identity schema marking the items of an array trait as password identifiers; a SCIM provider is sent them all, and decides which sign in; SAP Customer Data Cloud signs in with every email, and one phone.
- `metadata`: keep the primary ones as identifiers, and the others in `app_metadata.secondary_emails` and `secondary_phones`, which nobody can log in with.
- `drop`: keep the primary ones only.

The import report's `dropped_identifiers` lists every identifier an imported user can't log in with: the ones moved or dropped, and those a target keeps elsewhere (a phone as a Keycloak attribute) or has no room for (a username on Firebase). `validate` flags the last two as well, unless the strategy is `metadata` or `drop`.

## Migrating from a flat file

```sh
iamigrate export --source flatfile --in users.csv --format csv --out ./export/
iamigrate validate --in ./export/users.cmf.jsonl.gz --mapping ./export/mapping.yaml --target auth0
```

If the file's columns are named differently, or it is nested JSON, describe them in a `mapping.yaml` and either pass it to `export`, or rewrite the file first with `prepare`:

```yaml
# mapping.yaml
fields:
  - {source: UserID, cmf: source_id}
  - {source: Mail, cmf: email, transform: "trim|lowercase"}
  - {source: Active, cmf: blocked, transform: not}
  - {source: profile.name.first, cmf: given_name}   # nested JSON
  - {source: hash, cmf: password}                   # sha256 hex digest + salt column:
  - {cmf: password_algorithm, default: sha256}
  - {cmf: password_encoding, default: hex}
  - {source: salt, cmf: password_salt}
  - {cmf: password_salt_encoding, default: hex}
```

```sh
iamigrate export --source flatfile --in users.json --format json --mapping mapping.yaml --out ./export/
# or
iamigrate prepare --in users.json --format json --mapping mapping.yaml --out users-prepared.csv
```

`prepare` also flags password hashes that `export` couldn't read (wrong algorithm for the digest's size, bad encoding, a salt with no encoding), and the [password hashes guide](https://www.cerberauth.com/docs/iamigrate/guides/prepare-password-hashes/) covers salts, encodings and packed formats.

## Migrating from a SQL database

Users kept in an application's own database are exported by a query: each row is one record, its column names the fields a `mapping.yaml` maps, exactly as for a flat file. The export runs in one read-only transaction and streams the rows. `--driver` is required, and the DSN is read from `--dsn-file` or `$SQL_DSN`, never stored with a job.

```sh
export SQL_DSN="file:./app.db?mode=ro"
iamigrate export --source sql --driver sqlite --query "SELECT id, mail, pw FROM users" --mapping mapping.yaml --out ./export/
```

The drivers are:

- `sqlite`: a database file path or a `file:` URI.
- `postgres`: a `postgres://` URL or a `key=value` connection string, whose `sslmode`, `sslrootcert`, `sslcert` and `sslkey` settings configure TLS. The export runs in a read-only, repeatable-read transaction, so it sees one snapshot of the database.
- `mysql`, for MySQL and MariaDB: a `user:password@tcp(host:3306)/database` DSN, whose `tls` parameter configures TLS. The export runs in a read-only transaction over a consistent snapshot and streams the rows; `BINARY`, `VARBINARY` and `BLOB` columns are read as bytes, `BIT` ones as numbers.
- `sqlserver`, for SQL Server and Azure SQL: a `sqlserver://` URL or `key=value` DSN, whose `encrypt`, `TrustServerCertificate` and `certificate` settings configure TLS and `fedauth` Microsoft Entra authentication. The export reads one snapshot when the database has `ALLOW_SNAPSHOT_ISOLATION` on; `varbinary` columns are read as bytes. SQL Server has no read-only transaction: the export's is rolled back, and a `db_datareader` login keeps it from writing at all.

Binary columns come through as bytes (read as hex), so hashes and salts stored as `BLOB` are described like a flat file's. An optional `--memberships-query` (`user_id`, `organization`, `role`) fills the users' memberships. See [Export users from a SQL database](https://www.cerberauth.com/docs/iamigrate/guides/export/sql/).

## Migrating from an application's database

Some applications are sources of their own: `export --source <app>` runs a built-in query over their tables and reads their password hashes, with no `mapping.yaml` to write. `--driver` and the DSN are the [SQL source](#migrating-from-a-sql-database)'s. `--table-prefix` names tables installed under another prefix, and `--query` replaces the built-in query on a customized schema (it must return the same columns).

```sh
export SQL_DSN='user:password@tcp(db:3306)/app'
iamigrate export --source drupal --driver mysql --out ./export/
```

A password hashed in a way iamigrate can't carry is kept as non-portable, and its user listed in the manifest's `requires_password_reset`. One that may be in clear is left out, its user listed too.

| `--source` | Passwords carried | Reset required |
|---|---|---|
| `drupal` (8 and later) | bcrypt (10.1+), Argon2 | `$S$` and `$P$` hashes of earlier versions |
| `joomla` (`--table-prefix` required) | bcrypt, Argon2, MD5 and salted MD5 | phpass (`$P$`) |
| `mediawiki` (1.24 and later; blocks aren't read) | PBKDF2, bcrypt, Argon2, `:A:` MD5 | salted `:B:` and layered hashes |
| `prestashop` | bcrypt, and MD5 with the shop's `_COOKIE_KEY_` in `--app-secret` or `$APP_SECRET` | MD5 without the key |
| `opencart` | bcrypt, Argon2, MD5 | salted SHA-1 of OpenCart 2 and 3 |
| `medusa` (customers with an account, their other providers linked; PostgreSQL) | none | its scrypt-kdf hashes |
| `xenforo` (2, connected accounts linked) | bcrypt and Argon2 (`XF:Core12`) | XenForo 1.0/1.1 and imported hashes |
| `mybb` | none | `md5(md5(salt) + md5(password))` |
| `smf` | SHA-1 of 2.0 accounts | 2.1's bcrypt over the member name and password |
| `nextcloud`, `owncloud` | versioned bcrypt and Argon2, SHA-1 | legacy bcrypt peppered with `passwordsalt` |
| `gitlab` (identities linked) | bcrypt, PBKDF2-SHA512 (FIPS) | |
| `gitea`, `forgejo` (external logins linked) | PBKDF2, Argon2, scrypt, bcrypt | |
| `suitecrm` | unsalted MD5 | bcrypt over the password's MD5 |
| `devise` | bcrypt | peppered hashes (give `config.pepper` as `--app-secret`) |
| `laravel` | bcrypt, Argon2 | |
| `spring-security` (`users` and `authorities` tables) | bcrypt, Argon2, scrypt, PBKDF2, message digests, `{ldap}` | `{sha256}`; `{noop}` and other cleartext, never exported |
| `aspnet-identity` (external logins linked) | PBKDF2 (both versions) | |
| `django` (`auth_user`) | PBKDF2, Argon2, bcrypt, scrypt, MD5, SHA-1 | `bcrypt_sha256` |
| `authjs`, `authjs-prisma` (provider accounts linked) | Auth.js stores none | |

## Migrating to an application's database

Some of these applications are targets too: `import <app>` writes the users into the application's own tables, with SQL. `diff` and `validate --target` work as for the other targets; `rollback` needs the import's `--report`, and deletes only the users that import created.

```sh
export TARGET_SQL_DSN='postgres://user:password@db/app'
iamigrate import devise --driver postgres --in ./export/users.cmf.jsonl.gz
iamigrate diff devise --driver postgres --in ./export/users.cmf.jsonl.gz
iamigrate rollback devise --driver postgres --in ./export/users.cmf.jsonl.gz --report ./export/import-report.json
```

- The DSN is read from `$TARGET_SQL_DSN`, not `$SQL_DSN`: an import never writes to the database an export just read. Try it on a copy of the database first.
- Create the application's tables with its own migrations before the import. `--table users=members` (repeatable) and `--table-prefix` give the names of renamed ones.
- Each user is written in a transaction of its own. One the application already has is reported as `USER_EXISTS`, or updated with `--upsert`.
- `--upsert` replaces what the file has, the password included, and keeps the rest. It never unlocks, unbans or restores a user the application blocked or deleted, and doesn't mark an email verified while the user keeps a password the file doesn't have: whoever signed up with it may not own the email.
- Each run writes its own report: keep them all to be able to roll back. An import that stops halfway leaves its users in, listed in `import-report.partial-<time>.json`; run it again to import the others.
- When the users table has a text key, users keep their source ID; so do they with a UUID key if it is one. Otherwise they get a new ID, recorded in the report's `target_ids`. A source ID that is only a number never matches a user the application has.
- A column the application added is set with `target_fields` in `mapping.yaml`, a required one included:

  ```yaml
  target_fields:
    - {cmf: app_metadata.plan, target: columns.plan, default: free}
  ```

- Federated logins are linked for the providers named in the mapping's `providers`; the others are listed in `pending_links`. Metadata is only imported where the mapping sends it.
- A blocked user fails to import when the application has no column to tell, rather than being able to sign in.

| Target | Passwords carried | Notes |
|---|---|---|
| `devise` | bcrypt | `config.pepper` must not be set: hashes from elsewhere don't have it. `confirmed_at`, `locked_at`, `provider` and `uid` are set when the table has them. Index `provider, uid` before a large import that links logins |
| `laravel` | bcrypt, Argon2i and Argon2id | Argon2 needs `hashing.driver` set to it, or `HASH_VERIFY=false`. Emails are stored in lower case; a blocked user is soft deleted (`deleted_at`) |
| `spring-security` | bcrypt, Argon2, scrypt with a 32-byte hash, PBKDF2 with an encoder's own parameters | For the `DelegatingPasswordEncoder`, Spring Security's default. Users need `app_metadata.authorities` (`ROLE_USER,ROLE_ADMIN`), and have no email: the username, else the email, is the login. Authorities are added to those a user has, never removed |
| `aspnet-identity` | PBKDF2 with a salt of 16 bytes or more | Users sign in with their username, else their email. A blocked user is locked out. An email another user has is refused, as Identity fails to look up either of them by it |
| `django` | PBKDF2 (SHA-256 or SHA-1) and scrypt with a text salt, Argon2, bcrypt, within the 128 characters of the column | bcrypt needs `BCryptPasswordHasher` in `PASSWORD_HASHERS`. A custom user model is `--table auth_user=accounts_user`, and needs a `username` column |
| `better-auth` | bcrypt, Argon2, its own scrypt | bcrypt and Argon2 need `emailAndPassword.password.verify` configured for them, or signing in fails. The username, phone number and admin (`banned`) plugins' columns are filled when there. Index `providerId, accountId` of `account` before a large import that links accounts. From Auth.js: export `authjs`, then import with `providers: {github: github}` and so on in the mapping |

## Migrating from an LDAP directory

`export --source ldap` reads the users of OpenLDAP, 389 Directory Server and other LDAP directories, a page at a time:

```sh
export LDAP_BIND_PASSWORD=...
iamigrate export --source ldap --url ldaps://ldap.example.com --base-dn dc=example,dc=com \
  --bind-dn cn=migration,dc=example,dc=com --groups-as organizations --out ./export/
```

- The connection must be `ldaps://` or use `--starttls`; `--insecure` allows neither. `--ca-file` names a private certificate authority.
- The bind DN needs to read `userPassword`, or users come out without a password. `{SSHA}` and the other RFC 2307 digests, `{PBKDF2...}` (OpenLDAP and 389 DS), `{ARGON2}` and `{CRYPT}` bcrypt are carried over; other hashes are marked non-portable, and cleartext values are never exported.
- `--filter` selects the users (`(objectClass=inetOrgPerson)`). Attributes map as in inetOrgPerson (`mail`, `uid`, `givenName`, `sn`, `telephoneNumber`, `mobile`), `entryUUID` or `nsUniqueId` is the source ID, and locked accounts are `blocked`. A `mapping.yaml` passed with `--mapping` changes any of them, its source fields being attribute names (`mail.1` for a second value, `dn`):

  ```yaml
  fields:
    - {source: employeeNumber, cmf: source_id}
    - {source: departmentNumber, cmf: app_metadata.department}
  ```

- `--groups-as organizations|roles|none` says what `groupOfNames`, `groupOfUniqueNames` and `posixGroup` entries become (`--group-base-dn`, `--group-filter` to choose others). Nested groups aren't followed.

## Migrating from Active Directory

`export --source activedirectory` is the LDAP source with Active Directory's attributes, and takes the same flags:

```sh
export LDAP_BIND_PASSWORD=...
iamigrate export --source activedirectory --url ldaps://dc.corp.example.com --base-dn DC=corp,DC=example,DC=com \
  --bind-dn migration@corp.example.com --groups-as roles --out ./export/
```

- Active Directory never gives out passwords over LDAP, so users come out without one, listed in the manifest's `requires_password_reset`: plan a reset.
- `objectGUID` is the source ID; `mail` the email (`userPrincipalName` when there is none, else kept in `app_metadata.user_principal_name`), `sAMAccountName` the username. Disabled and locked out accounts are `blocked`.
- Nested groups are followed: a user is in every group they belong to directly or through other groups (their primary group, such as Domain Users, apart).
- The bind is a simple bind over LDAPS; Kerberos (GSSAPI) isn't supported yet.

## Migrating with SCIM 2.0

Many identity providers and CIAMs provision users over SCIM 2.0 (RFC 7643, RFC 7644), which `iamigrate` reads and writes:

```sh
export SCIM_TOKEN=...   # or --token-url with --client-id and --client-secret
iamigrate export --source scim --url https://example.com/scim/v2 --groups-as organizations --out ./export/
iamigrate import scim --url https://other.example.com/scim/v2 --in ./export/users.cmf.jsonl.gz
iamigrate diff scim --url https://other.example.com/scim/v2 --in ./export/users.cmf.jsonl.gz
```

- SCIM never returns passwords, and takes no hash: exported users have none, `validate` reports the passwords of a file as unsupported, and `import` creates users without one and lists them in `requires_password_reset`.
- Core and enterprise attributes map to CMF; the others, extensions included, are kept in `app_metadata`, and `externalId` as `app_metadata.external_id`. `active: false` is `blocked`. On import, only the enterprise attributes of `app_metadata` are sent: SCIM has no place for the others.
- `--groups-as organizations|roles|none` says what groups become; nested groups aren't followed. On import, organizations and roles are both created as groups, their `externalId` telling them apart, and `--upsert` replaces users the provider has.

Tested against [scimply](https://github.com/cerberauth/scimply).

## Migrating with SAP Customer Data Cloud

SAP Customer Data Cloud (Gigya) is a source and a target:

```sh
export SAP_CDC_API_KEY=... SAP_CDC_DATA_CENTER=eu1 SAP_CDC_USER_KEY=... SAP_CDC_SECRET=...
iamigrate export --source sap-cdc --out ./export/
iamigrate import sap-cdc --in ./export/users.cmf.jsonl.gz
iamigrate diff sap-cdc --in ./export/users.cmf.jsonl.gz
iamigrate rollback sap-cdc --in ./export/users.cmf.jsonl.gz --report ./export/import-report.json
```

Requests are signed with an application's userKey and secret; the application needs permission for `accounts.search`, `accounts.getAccountInfo`, `accounts.importFullAccount` and `accounts.deleteAccount` (and `accounts.tfa.getProviders` for `--count-tfa`).

- **Export** pages through registered accounts with a cursor; `--query` takes a `WHERE` clause and `--limit` caps a trial run. `data.*` and `preferences` land in `app_metadata`, other profile attributes in `user_metadata`. PBKDF2, bcrypt, Argon2 and salted digests are carried over; other hashes are marked non-portable. Unregistered and lite accounts are listed as skipped, accounts without a usable password in the manifest's `requires_password_reset`, and social identities counted in `non_portable_identities`.
- **Import** creates one account per user with the user's source ID (or assigned target ID) as `uid`; `--upsert` overwrites existing accounts. `app_metadata` is written to `data`, `user_metadata` to `profile`, and `target_fields` can set `data.*`, `profile.*` or `preferences.*`.

The connector follows SAP's REST reference and hasn't been run against a live site yet. Check these on yours first: the digest behind plain `pbkdf2` (read as HMAC-SHA1), and where the salt goes for an imported digest with no `format` (read as after the password).

## Migrating with Ory Kratos

Kratos can be either side of a migration: export identities out of a running
instance via its Admin API, or import a CMF file into one.

```sh
export KRATOS_ADMIN_URL=http://127.0.0.1:4434

# Export every identity (with its bcrypt/argon2id password hash) into CMF
iamigrate export --source kratos --out ./export/

# ...or import a CMF file as new identities against a given schema
iamigrate import kratos --in ./fixtures/users.cmf.jsonl.gz --schema-id default

# Reconcile a CMF file against the live instance after import
iamigrate diff kratos --in ./fixtures/users.cmf.jsonl.gz

# Delete the identities that import created (--dry-run lists them first)
iamigrate rollback kratos --in ./fixtures/users.cmf.jsonl.gz --report ./fixtures/import-report.json
```

When the identity schema marks the items of an array trait as password identifiers (Ory's "multiple emails" schema), `import kratos` writes every email, and every phone, into it, the primary one first, so each signs in with the same password, and `export --source kratos` reads them all back. The trait is found in the schema (`items` with `format: email` or `tel`), or named with `target_fields: [{cmf: emails, target: traits.<name>}]` in `mapping.yaml`.

Kratos only supports importing pre-existing bcrypt and argon2id password
hashes and totp/lookup_secret (recovery codes) MFA factors -- see
`iamigrate validate --target kratos` to catch anything else before running
an import. A disposable Kratos instance for trying this locally is in
[`.docker/kratos`](.docker/kratos).

## Migrating with Keycloak

Keycloak can also be either side of a migration: import a CMF file into a
realm via the Admin API, or export a realm's users (with their password
hashes) from a `kc.sh export` realm export, since the Admin API never
returns hashes.

```sh
# Import a CMF file as new users into a realm
iamigrate import keycloak --in ./fixtures/users.cmf.jsonl.gz \
  --url http://127.0.0.1:8080 --realm acme --username admin --password admin

# ...or export a `kc.sh export` realm export into CMF
iamigrate export --source keycloak --in ./realm-export --out ./export/

# Reconcile a CMF file against the live realm after import
iamigrate diff keycloak --in ./fixtures/users.cmf.jsonl.gz \
  --url http://127.0.0.1:8080 --realm acme --username admin --password admin
```

With `--with-organizations`, the export also writes the realm's organizations and realm roles to `organizations.cmf.jsonl` and `roles.cmf.jsonl`, and each user's memberships and global roles, for a target with organizations and roles. `--groups-as-organizations` takes the organizations from the top-level groups instead, a group's roles becoming its members' roles there; `--client-roles` adds the roles of your own clients, named `<client>:<role>`. Keycloak's built-in roles are left out. A job takes `--export-organizations true`, `--export-groups-as-organizations true` and `--export-client-roles true`.

Keycloak only supports importing pre-existing pbkdf2 and argon2 password
hashes (its two built-in hash providers) and totp MFA factors -- see
`iamigrate validate --target keycloak` to catch anything else before running
an import. A disposable Keycloak instance for trying this locally is in
[`.docker/keycloak`](.docker/keycloak).

## Migrating with Firebase Authentication

Firebase Authentication can also be either side of a migration: import a CMF
file into a project with the Identity Toolkit bulk endpoint, or export a
project's users, with their password hashes, from the same API.

```sh
# Import a CMF file as new users into a project
iamigrate import firebase --in ./fixtures/users.cmf.jsonl.gz \
  --project acme-prod --service-account ./service-account.json

# ...or export a project into CMF, with the password hash parameters from
# the Firebase console (Authentication > Users > Password hash parameters)
iamigrate export --source firebase --project acme-prod --service-account ./service-account.json \
  --hash-signer-key "$SIGNER_KEY" --hash-salt-separator "$SALT_SEPARATOR" --out ./export/

# Reconcile a CMF file against the live project after import
iamigrate diff firebase --in ./fixtures/users.cmf.jsonl.gz \
  --project acme-prod --service-account ./service-account.json
```

Firebase only supports importing bcrypt and scrypt password hashes (plus
SMS second factors) -- see `iamigrate validate --target firebase` to catch
anything else before running an import. Firebase hashes passwords with a
modified scrypt keyed by per-project secrets that no API returns, so an
export without `--hash-signer-key` marks every password non-portable. A
disposable Firebase Auth emulator for trying this locally is in
[`.docker/firebase`](.docker/firebase); it stores imported password hashes
but doesn't verify them, so checking that logins work needs a real project.

With `--with-organizations`, `export --source firebase` also writes the Identity Platform tenants to `organizations.cmf.jsonl` and exports each tenant's users as members of it, their source ID `<tenant>:<localId>`. Each tenant hashes passwords with its own parameters, read from the tenant when the caller has `firebaseauth.configs.getHashConfig`; without it, its users' hashes are exported as non-portable. A job takes `--export-organizations true`.

## Migrating into AWS Cognito

AWS Cognito is a destination only: it has no API that returns a password
hash, and none that takes one. `import cognito` creates the users of a CMF
file in a user pool with the admin API, without their password. Each gets a
random one nobody knows, so that it can use "Forgot password"; the import
report lists them under `requires_password_reset`.

```sh
# Import a CMF file as new users into a user pool (AWS credentials from the
# environment, the region from the pool ID)
iamigrate import cognito --in ./fixtures/users.cmf.jsonl.gz \
  --user-pool-id eu-west-1_AbCdEfGhI

# Reconcile a CMF file against the live pool after import
iamigrate diff cognito --in ./fixtures/users.cmf.jsonl.gz \
  --user-pool-id eu-west-1_AbCdEfGhI
```

Users that must keep their password can instead be migrated on their first
sign-in by a Migrate user Lambda trigger, which iamigrate doesn't deploy. See
[Import users into AWS Cognito](https://www.cerberauth.com/docs/iamigrate/guides/import/cognito/).

## Exporting from Auth0

Auth0 can also be a source: `export --source auth0` runs a user export job and
writes every user of the tenant into CMF, with only the attributes you pick.
It can't export password hashes, which Auth0 never returns through its API, so
users come out without a password; getting the hashes takes a request to Auth0
support (see the [export guide](https://www.cerberauth.com/docs/iamigrate/guides/export/auth0/)).

```sh
export AUTH0_DOMAIN=your-tenant.us.auth0.com
export AUTH0_TOKEN=...
iamigrate export --source auth0 --fields email,email_verified,given_name,family_name --out ./export/
```

`--with-organizations` also exports the tenant's organizations and roles, to `organizations.cmf.jsonl` and `roles.cmf.jsonl` next to the users file, and each user's memberships and global roles, so `import` recreates them on a target with organizations and roles. It needs the `read:organizations`, `read:organization_members`, `read:organization_member_roles`, `read:roles` and `read:role_members` scopes, and waits out the Management API's rate limits. A job takes `--export-organizations true`.

Accounts linked into a user come out as its [linked identities](#linked-identities): database and passwordless accounts as `local` ones, social and enterprise logins as `federated` ones, their `provider` the connection's name. They are read from the `identities` field; when the export job doesn't return it whole, iamigrate reads it user by user, within the Management API's rate limits. In a password hash export from Auth0 support, a linked account's hash goes into the `password` of its linked identity, matched on `source_id`.

## Exporting from Azure AD B2C

Azure AD B2C is a source only: `export --source azure-ad-b2c` pages through a
tenant's users with Microsoft Graph and writes them into CMF. Graph never
returns password hashes, so users come out without a password and will have to
reset it (see the [export guide](https://www.cerberauth.com/docs/iamigrate/guides/export/azure-ad-b2c/)). The app
registration needs the `User.Read.All` application permission.

Every local identity is kept: the sign-in emails (`emailAddress`, `emailAddress1`…) come first in `emails`, phone types in `phones`, the first `userName` is the `username`, and further ones and federated identities are [linked identities](#linked-identities). Say what your own sign-in types are in a `mapping.yaml` passed with `--mapping`; the others are left out and listed in the manifest's `dropped_identifiers`.

```yaml
identities:
  employeeId: username
```

```sh
export AZURE_TENANT_ID=your-tenant.onmicrosoft.com
export AZURE_CLIENT_ID=...
export AZURE_CLIENT_SECRET=...
iamigrate export --source azure-ad-b2c --filter "creationType eq 'LocalAccount'" --out ./export/
```

## Resumable jobs

`iamigrate job` runs export, validate, import and verify as one job whose
state is saved to disk, so a crash or restart carries on where it stopped
instead of starting over. Mid-way through a chunked Auth0 import, chunks that
already succeeded are not submitted again.

```sh
id=$(iamigrate job create --source flatfile --in users.csv --target kratos --users ./work/users.cmf.jsonl.gz)
iamigrate job run "$id"      # run it, or resume it after an interruption
iamigrate job status "$id"
```

See the [`job` reference](https://www.cerberauth.com/docs/iamigrate/reference/cli/job/).

### Publishing a job's reports

`job create --publish <uri-prefix>` uploads the job's reports when it finishes or fails, to `<prefix>/<job-id>/`, through the [storage layer](#files-and-uris): a path, or an `s3://`, `gs://`, `azblob://` or `sftp://` URI.

```sh
id=$(iamigrate job create --source flatfile --in users.csv --target kratos --users ./work/users.cmf.jsonl.gz \
  --publish s3://audit-bucket/migrations --encrypt age:age1...)
```

- It uploads `job.json` (the outcome and counts), `manifest.json` (the export), `validation.json` (problems and warnings, when there are any), `report.json` (the import) and `diff.json` (the verification), as far as the job got, then `index.json` listing each file with its SHA-256. The index only names the files, and stays readable; the reports are encrypted to the `--encrypt` recipients when there are any.
- `passwords.csv` and `answer-key.json`, when they sit next to the job's `--users` file, are published only encrypted: without a recipient they are left out, and the index says so.
- Each file is visible only once complete, and running a finished job again (`job run <id>`) uploads them again to the same names, overwriting what was there. A failed upload is recorded, and doesn't change how the job ended.
- Where they went is in `job status` and `job status --json` (`published`), in the report of the API, and in the data of the `job.done` and `job.failed` events (`published.location`, `published.files`).

## Hooks

Hooks let your own code react to a migration and make its per-user decisions,
through signed, batched HTTP webhooks. Events notify you (a job starting, each
user's import outcome), and some can veto a step or decide its outcome.
Strategies hand you a decision iamigrate otherwise makes itself: the ID a user
gets in the target, a custom field transform, which users are imported, the
final payload sent to the target, how users are looked up when verifying.

```yaml
# hooks.yaml: where your code is, passed with --hooks
version: 1
handlers:
  audit:
    webhook: {url: https://hooks.example.com/iamigrate, secret_env: IAMIGRATE_HOOK_SECRET}
events:
  import.after: {handler: audit}
```

```yaml
# mapping.yaml: which decisions it makes, by handler name
target: auth0
ids:
  target: {strategy: uuidv5, namespace: 6ba7b811-9dad-11d1-80b4-00c04fd430c8}
strategies:
  import.user: {handler: audit}
```

```sh
iamigrate job --hooks hooks.yaml run "$id"
```

With no hooks configured, nothing changes. See the [hooks reference](https://www.cerberauth.com/docs/iamigrate/reference/hooks/)
for every event and strategy, the request format and how to verify its
signature, and the [`mapping.yaml` reference](https://www.cerberauth.com/docs/iamigrate/reference/mapping/).

## Telemetry

The CLI collects anonymous usage data to help improve the tool: which command ran, the names (never the values) of the flags used, how the command exited and how long it took, the CLI version, OS and architecture, and basic resource usage, how often a command was mistyped (never what you typed), whether it crashed (never the crash message), plus a few counts and timings that never contain your data: how long an export took and how many users it wrote and skipped, by source, how many exported password hashes use each hash algorithm, how many users an import run created, found already existing or failed, by target, and how `job run` ended (final state and failing step). `iamigrate serve` is reported as a long-running process: a start, a heartbeat every 15 minutes with its uptime and memory and CPU use, and a stop with why it stopped; the settings it runs with (job store kind, whether a token, hooks, watchers and rescan are on, each as a fixed value), how many jobs it is running at each heartbeat, how the jobs it ran ended, and the API requests it serves by route (`GET /jobs/{id}`, never an ID) with their duration. Interactive runs also include a random install and session identifier, the shell and terminal emulator you run it in (from a fixed list) and whether its output is piped; runs in CI are fully anonymous. Users, identifiers, hashes, credentials, domains and error messages are never collected. You can opt out of telemetry by passing the `--sqa-opt-out` flag, or by setting `DO_NOT_TRACK=1` (or `ARGVIO_DISABLED=1`).

## Learn more

- [Documentation](https://www.cerberauth.com/docs/iamigrate/)
- [CLI reference](https://www.cerberauth.com/docs/iamigrate/reference/cli/)

## License

MIT, see [LICENSE](LICENSE).
