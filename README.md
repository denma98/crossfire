# crossfire

**Broken access control (BOLA/IDOR, BFLA) tester for HTTP APIs.**

crossfire takes API traffic recorded as one user (a HAR file), replays it as
other users and unauthenticated, swaps object IDs between users' requests, and
diffs normalised responses to find where the API hands one user's data or
functions to another. These are
[OWASP API Top 10](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
**API1:2023 Broken Object Level Authorization** and **API5:2023 Broken
Function Level Authorization**.

Each finding comes with the request and response that prove it. A baseline
file makes CI fail only on new issues.

> Only test systems you are authorized to test. crossfire sends requests only
> to hosts on your allow list, and replays only `GET`, `HEAD` and `OPTIONS`
> unless you pass `--unsafe`.

> **Work in progress: don't rely on a clean result alone.** If every request is
> skipped (for example because the sessions expired), crossfire tests nothing
> but still prints "✓ No broken access control found" and exits 0. Compare the
> skipped count with the recorded count. See [Known issues](#known-issues).

## How it works

1. **Record.** Export a HAR from the browser's dev tools for each test user,
   or record scripted traffic through `crossfire record`, a recording
   reverse proxy. An admin's HAR enables function-level tests.
2. **Harvest IDs.** Object IDs are collected from paths, query strings,
   and JSON request and response bodies: numbers, UUIDs, opaque IDs, values
   under `*_id`-style keys, and the users' own markers such as usernames.
   Path segments that differ only between users' recordings are learned as
   IDs too (titles, slugs). Each ID is tagged with the kind of object it
   names (`/orders/101`, `order_id`, `orders[].id` → *order*), and an ID is
   *owned* by a user when only that user's traffic contains it.
3. **Control.** Every request is first replayed as its owner. If that
   fails (an expired session or changed data), the request is skipped
   rather than guessed at, and the fresh response becomes the baseline.
4. **Replay.** Each request is sent again as every other identity and
   unauthenticated, with the original credentials stripped.
5. **Swap.** Each user's own IDs are replaced with other users' IDs of the
   same kind, in path segments, query parameters and JSON body fields. The
   request goes out with the user's own credentials.
6. **Diff.** Responses are normalised: timestamps, request IDs, tokens and
   other volatile fields are dropped. They are then compared leaf by leaf
   with the owner's response. A replay is reported only with evidence that
   it returned *someone else's* data:
   - the victim's markers (email, username, VIN, …) appear in the response,
   - IDs only the victim's traffic had appear in the response, or
   - the request names an object only the victim owns and the response
     matches the victim's.

   A route that returns the caller's own data (`/me`), a public catalogue,
   and a server that ignores the swapped ID are all recognised and not
   reported. A route only more privileged identities used, which a less
   privileged one can call, is a **BFLA** finding.

Severity: **high** when the response shows the victim's data, or when the
caller was unauthenticated. **Medium** when the evidence is the request's
object alone. **Low** for an accepted write whose response doesn't show
whose object changed (check those by hand).

## Example

The repo has a small API that is vulnerable on purpose ([internal/demo](internal/demo/demo.go)):

```
$ go build -o bin/ ./cmd/...
$ ./bin/demoapi -write-hars examples/demo &        # serves 127.0.0.1:8088, records alice/bob/admin
$ ./bin/crossfire scan --config examples/demo/crossfire.json

crossfire: 3 identities, 18 recorded requests, 60 requests sent, 15 ID swaps tried
  18 denied as expected, 4 returned the caller's own or shared data, 2 state-changing requests skipped (use --unsafe)

✗ 22 broken authorization checks on 4 endpoints (22 new)

[HIGH] BFLA GET /api/admin/users  (API5:2023)  NEW
    replay    alice → admin's data
    replay    bob → admin's data
  why:
    - response contains admin's markers: admin@example.com
    - alice (level 1) reached an endpoint only identities at level 10 or above used
  ...
[HIGH] BOLA GET /api/invoices/{id}  (API1:2023)  NEW
    replay    anonymous → alice's data
    id-swap   alice → bob's data  [path segment 3: 3f2b8c1e-… → 9a8b7c6d-…]
  evidence (anonymous → alice, replay):
    > GET /api/invoices/3f2b8c1e-6a4d-4e2b-9b7a-1c2d3e4f5a61 HTTP/1.1
    < HTTP 200
    < {"amount":42,"email":"alice@example.com","invoice_id":"3f2b8c1e-…","username":"alice"}
[HIGH] BOLA GET /api/orders            id-swap alice → bob  [query parameter user_id: 1 → 2]
[HIGH] BOLA GET /api/users/{id}        id-swap alice → bob  [path segment 3: 1 → 2]
```

The correctly protected routes (`/api/me`, `/api/orders/{id}`,
`/api/admin/stats`) and the public `/api/products` are not reported. With
`--unsafe`, the JSON-body BOLA (`POST /api/orders/lookup {"order_id":…}`) and
the write BOLA (`PUT /api/users/{id}/email`) are found as well.

## Configuration

```json
{
  "allow": ["127.0.0.1:8088"],
  "identities": [
    {"name": "alice", "role": "user",  "har": ["alice.har"], "markers": ["alice@example.com"]},
    {"name": "bob",   "role": "user",  "har": ["bob.har"],
     "headers": {"Authorization": "Bearer ${env:BOB_TOKEN}"}, "markers": ["bob@example.com"]},
    {"name": "admin", "role": "admin", "har": ["admin.har"]}
  ],
  "public": ["^/api/products$"],
  "ignore": ["^/static/"],
  "baseURL": "https://staging.example.test"
}
```

- `allow` is required: requests to any other host are never sent.
- Credentials come from `headers` (with `${env:VAR}` references) or, if no
  headers are given, from the auth headers recorded in the identity's HAR.
  `Authorization`, `Cookie`, `X-Api-Key` and similar are always stripped
  and replaced. Their values are redacted in every report.
- `role` / `level` order privilege: anonymous 0, user 1, admin 10.
- `markers` are values unique to an identity. They are the strongest
  evidence of a leak.
- `public` routes are expected to be readable by everyone. `ignore` skips
  routes entirely. `baseURL` replays recorded traffic against another origin.

## Usage

```
crossfire scan   --config crossfire.json [--allow host]... [--unsafe] [--rps 5]
                 [--baseline f] [--write-baseline f] [--fail-on high|medium|low|none]
                 [--threshold 0.8] [--json] [-o out] [-v]
crossfire record --target http://localhost:5000 --out alice.har [--listen 127.0.0.1:8081]
```

### In CI

```
crossfire scan --config crossfire.json --write-baseline baseline.json   # accept what exists today
crossfire scan --config crossfire.json --baseline baseline.json --fail-on medium
```

The second command exits 1 only for findings that are not in the
baseline. Fingerprints don't depend on the concrete IDs, so they stay stable
when test data changes. See
[examples/github-action/crossfire.yml](examples/github-action/crossfire.yml)
for a pull-request workflow against a staging environment.

## Validation

| Target | Setup | Found | Not reported (correct) |
|---|---|---|---|
| Built-in demo | `go test ./internal/engine` | every vulnerable route: path, query and JSON-body BOLA, unauthenticated access, BFLA, write BOLA | `/me`, owner-checked orders, admin-only stats, public products |
| [OWASP VAmPI](https://github.com/erev0s/VAmPI) (vulnerable mode) | [examples/vampi](examples/vampi) | BOLA on `GET /books/v1/{title}` (another user's book secret, by replay and by title swap); `GET /users/v1/{username}` readable by other users and unauthenticated; with `--unsafe`, `PUT /users/v1/{username}/email` as *low, unconfirmed* | `/me`, the public book list |
| [OWASP crAPI](https://github.com/OWASP/crAPI) | [examples/crapi](examples/crapi/session/main.go) | BOLA on `GET /identity/api/v2/vehicle/{uuid}/location` (another user's car location, crAPI challenge 1); BOLA on `GET /workshop/api/mechanic/mechanic_report?report_id=` (another user's report, challenge 2); BOLA on `GET /workshop/api/shop/orders/{id}`, also readable unauthenticated | dashboard, own vehicle list, own order list, products, community feed |

Running the third-party targets (all on 127.0.0.1, in Docker):

```
# VAmPI
docker run -d --name crossfire-vampi -p 127.0.0.1:5000:5000 -e vulnerable=1 erev0s/vampi
curl http://127.0.0.1:5000/createdb
bash examples/vampi/record.sh && crossfire scan --config examples/vampi/crossfire.json

# crAPI (docker-compose.yml from OWASP/crAPI deploy/docker; LISTEN_IP defaults to 127.0.0.1)
docker compose up -d crapi-web crapi-chatbot mailhog
go run ./examples/crapi/session -out examples/crapi && crossfire scan --config examples/crapi/crossfire.json
```

The recording scripts sign up fresh test users, give them objects (books;
vehicles, mechanic reports and orders), then record an ordinary session per
user. Generated HARs hold short-lived tokens for those local test accounts and
are not committed.

## Development

```
go test ./...                  # unit tests + end-to-end against the demo API
go build -o bin/ ./cmd/...
```

## Known issues

- **A scan that tested nothing looks clean.** When every recorded request is
  skipped, the report shows a ✓ and the exit code is 0, so a CI gate passes.
- **Blank token variables are accepted.** If `${env:VAR}` is set but empty, the
  scan runs without that credential. Unset variables are rejected.
- **Encoded slashes are lost when `baseURL` has a path.** With
  `https://host/v2`, an ID such as `a%2Fb` is sent as `a/b`.
- **Allow-list matching is case-sensitive.** A recorded host with capital
  letters doesn't match its lower-case entry, so its requests are not sent.
- **Baseline entries with an empty description are ignored**, so those findings
  are reported as new.
- **`--json` writes `"findings": null`** instead of `[]` when there are none.

## Limitations

- crossfire finds what the recorded traffic reaches. Routes nobody recorded
  are not tested. Record each role's main flows.
- Sessions must still be valid when you scan. Some APIs issue tokens that
  last about a minute (VAmPI). Record shortly before scanning, or pass
  fresh tokens through `headers` and env vars. Requests whose owner control
  replay fails are skipped and counted.
- A write that succeeds but whose response doesn't show whose object
  changed is reported as *low, unconfirmed*. Check the victim's object by hand.
- With `--unsafe` every state-changing request is sent once per identity.
  Use a disposable environment.

## License

[MIT](LICENSE)
