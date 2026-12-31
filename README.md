# vault-issuer

Run one trusted Unix program with one string from Vault KV v2 in its environment.
Go 1.22 or later, standard library only.

## Build and test

```sh
go test ./...
go vet ./...
go install .
```

Tests use ephemeral local TLS servers and synthetic credentials only.

## Usage

```text
vault-issuer MOUNT/PATH FIELD ENV_NAME -- PROGRAM [ARG ...]
```

Supply VAULT_ADDR (HTTPS origin with a system-trusted certificate) and
VAULT_TOKEN through an existing trusted session or supervisor. Use a short-lived
token with read access to the exact KV v2 data path. No login, token file
fallback, renewal or revocation is performed.

For example, with a mount named kv and a record at team/service:

```sh
vault-issuer kv/team/service api_key SERVICE_API_KEY -- ./consumer --once
```

The example requires read on `kv/data/team/service`. The client sends one
GET to `/v1/kv/data/team/service` with X-Vault-Token. It refuses redirects,
limits the response to 2 MiB and times out after 10 seconds. Vault returns
the entire record. Only the selected nonempty single-line string is injected.
Separate records by access boundary. The caller chooses the field and the
destination, so enforce authorization in Vault and trust the invocation.

Use a single mount segment. Path segments and field names start with an
ASCII letter, digit or underscore and may also contain dots and hyphens
after the first character. Use uppercase environment identifiers outside
the VAULT_ prefix. Choose application variables, never loader or shell controls.

The program replaces the issuer process, inheriting its streams, PID and
environment except VAULT_* and the replaced destination. No shell is added.
Signals and exit status belong to the program. Failures before execution
produce a generic diagnostic on stderr and exit 1.

Never pass credentials in arguments or enable shell tracing. The issuer
does not print values or write them to disk. The target, its descendants,
debuggers and privileged observers may access the environment. Avoid logging
it. This tool provides no sandbox and does not change the parent shell.
