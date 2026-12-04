# Lab 107: How JWT auth creates Vault clients

This lab measures exactly how the JWT auth method turns CI/CD logins into Vault clients. For
JWT/OIDC the client identity is the value of the claim named in the role's **`user_claim`**. Each
distinct value, **on each mount**, becomes one entity alias, one entity, and one client for the
month. Re-running a pipeline does not add clients. Changing the claim, the mount, or the namespace
does.

```text
 JWT (signed by the CI system)            Vault (namespace lab-107/)
 +---------------------------------+      +-------------------------------------------+
 | sub:  repo:acme/...:env:X-prod  |      | auth/<mount>/role/<role>                  |
 | repository: acme/platform-...   | ---> |   user_claim = sub  --> alias name        |
 | environment: X-prod             |      |   (alias name + mount accessor) -> entity |
 | iat / jti (new on every run)    |      |   entity used this month -> 1 client      |
 +---------------------------------+      +-------------------------------------------+
```

**Executed 2026-12-03** against the existing `vault-local` container (Vault **2.0.2+ent**, raft,
TLS on `127.0.0.1:8200`, license with `Consumption Billing`; the client counters keep running on
that license, see lab 106). All JWTs are self-signed locally and validated with
`jwt_validation_pubkeys`, so no external IdP is needed. The org `acme`, the repository
`acme/platform-mono`, the applications, the workspaces and the AWS account `111111111111` are
fictional.

## What the docs say

| Source | Statement |
| --- | --- |
| [Clients and entities][clients], table *Standard entity assignments* | JWT/OIDC: unique ID is "The presented claims (no default value)", configured with `user_claim`. |
| [JWT API, create role][jwt-api-role] | `user_claim` "will be used as the name for the Identity entity alias created due to a successful login. The claim value must be a string." |
| [Client count calculation][counting] | Each active entity is counted once per month, however many times it authenticates. |
| [Clients and entities][clients], *namespaces* | The same client in two namespaces is two entities. |

### Does any of this differ on Vault 1.19.x?

No difference is documented. The JWT row of the entity-assignment table comes from the shared
partial `authn-names.mdx`, and that row is identical in [v1.19.x][partial-119] and [v2.x][partial-2x]
(the only change in 2.x is an added SPIFFE row). The list of role parameters in the JWT API page is
also identical between [v1.19.x][jwt-api-119] and [v2.x][jwt-api] (compared parameter by parameter).
In 1.19.x the client concepts page lives at a different URL: [`/vault/docs/v1.19.x/concepts/client-count`][clients-119].
This lab ran on 2.0.2, so the 1.19.x statement is based on the docs, not on a 1.19.x run.

## Requirements

- The Docker setup in [`00-docker`](../00-docker/), with the Compose environment in `vault/`.
- Vault Enterprise (any version with client counting; this run used 2.0.2+ent).
- Vault CLI, `jq`, `openssl`, `uuidgen`.

> **Warning:** clients counted in this lab stay in the **current month's** count on this cluster.
> Deleting the namespace does not remove them. Run it on a lab or dev license only.

All commands start from the repository root and pass `-namespace=lab-107`. Client counters are
read from the root namespace.

## 1. Start the existing Docker Vault

```bash
cd vault
docker compose up -d

export VAULT_ADDR="https://127.0.0.1:8200"
export VAULT_CACERT="$PWD/certs/vault.crt"

until curl --silent --fail --cacert "$VAULT_CACERT" \
  "$VAULT_ADDR/v1/sys/health?standbyok=true&sealedcode=200" >/dev/null; do sleep 1; done
vault status
```

If `Sealed` is `true`:

```bash
for n in 1 2 3; do
  vault operator unseal "$(grep "Unseal Key $n:" certs/init.txt | cut -d' ' -f4)" >/dev/null
done
sleep 5   # let the raft node become active
```

```bash
export ROOT_TOKEN="$(grep 'Initial Root Token:' certs/init.txt | cut -d' ' -f4)"
export VAULT_TOKEN="$ROOT_TOKEN"
vault token lookup >/dev/null && echo "token OK"
```

## 2. Lab namespace, signing key, and helpers

```bash
export NS=lab-107
vault namespace delete $NS
until ! vault namespace list 2>/dev/null | grep -q "$NS/"; do sleep 1; done
vault namespace create $NS

# Scratch dir outside the repo for the signing key.
export LAB_TMP="$(mktemp -d)"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$LAB_TMP/signer.key"
openssl pkey -in "$LAB_TMP/signer.key" -pubout -out "$LAB_TMP/signer.pub"
```

On the first run the delete prints `... does not match target path "lab-107/"; nothing to do`.
That is expected.

Helpers. `mkjwt` signs an RS256 JWT with a **new `jti` and `iat` on every call**, like a real CI
run. `login` logs in **and uses the token once** (see the gotcha in step 3).

```bash
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# mkjwt '<json claims>' : adds iss, aud, iat, nbf, exp (5 min) and a fresh jti
mkjwt() {
  local now claims h p s; now=$(date +%s)
  claims=$(jq -c --argjson now "$now" --arg jti "$(uuidgen)" \
    '{iss:"https://token.actions.example.acme", aud:"https://vault.acme.example",
      iat:$now, nbf:$now, exp:($now+300), jti:$jti} + .' <<<"$1")
  h=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
  p=$(printf '%s' "$claims" | b64url)
  s=$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -sign "$LAB_TMP/signer.key" | b64url)
  printf '%s.%s.%s' "$h" "$p" "$s"
}

# login <mount> <role> '<claims>' : prints the entity_id
login() {
  local t
  t=$(env -u VAULT_TOKEN vault write -namespace=$NS -field=token \
      auth/$1/login role=$2 jwt="$(mkjwt "$3")") || return 1
  VAULT_TOKEN=$t vault token lookup -namespace=$NS -format=json | jq -r '.data.entity_id'
}

# GitHub Actions style claims for an environment
gha() {
  printf '{"sub":"repo:acme/platform-mono:environment:%s","repository":"acme/platform-mono","environment":"%s"}' "$1" "$1"
}

# A JWT mount that trusts the local key
jwt_mount() {
  vault auth enable -namespace=$NS -path=$1 jwt
  vault write -namespace=$NS auth/$1/config \
    jwt_validation_pubkeys=@"$LAB_TMP/signer.pub" \
    bound_issuer="https://token.actions.example.acme"
}

# Counters (root namespace) and entities (lab namespace)
clients_now() { vault read -format=json sys/internal/counters/activity/monthly \
  | jq -c '.data | {clients, entity_clients, non_entity_clients}'; }
clients_by_mount() { vault read -format=json sys/internal/counters/activity/monthly \
  | jq -c '.data.by_namespace[]? | select(.namespace_path=="lab-107/")
           | [.mounts[] | {(.mount_path): .counts.clients}] | add'; }
entities() { vault list -format=json -namespace=$NS identity/entity/id 2>/dev/null | jq length; }
aliases() { vault list -format=json -namespace=$NS identity/entity-alias/id | jq -r '.[]' \
  | while read a; do vault read -format=json -namespace=$NS identity/entity-alias/id/$a \
  | jq -c '.data | {mount_path, name, metadata}'; done | sort; }
```

**Baseline:**

```bash
clients_now; entities
# {"clients":0,"entity_clients":0,"non_entity_clients":0}
# 0
```

The rest of the lab reports **deltas** against this baseline. `clients_now` is cluster-wide, so on
a cluster with other activity this month the baseline is not 0; compare deltas only.

## 3. One mount per application, `user_claim=sub`

Two applications, each with its own mount and role. The role only accepts tokens from the shared
repository and from that application's environments (`payments-prod*` matches `payments-prod`
and `payments-prod-dr`).

```bash
for app in payments orders; do
  jwt_mount jwt-$app
  vault write -namespace=$NS auth/jwt-$app/role/gha-$app - <<EOF
{"role_type":"jwt","user_claim":"sub",
 "bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"glob",
 "bound_claims":{"repository":"acme/platform-mono","environment":"$app-prod*"},
 "token_policies":["default"],"token_ttl":"5m"}
EOF
done

for app in payments orders; do
  login jwt-$app gha-$app "$(gha $app-prod)"
  login jwt-$app gha-$app "$(gha $app-prod-dr)"
done

clients_now; entities; clients_by_mount; aliases
```

Hypothesis: one client per distinct `sub`, so prod and prod-dr are 2 clients. **Confirmed.**

```json
{"clients":4,"entity_clients":4,"non_entity_clients":0}
4
{"auth/jwt-payments/":2,"auth/jwt-orders/":2}
{"mount_path":"auth/jwt-payments/","name":"repo:acme/platform-mono:environment:payments-prod","metadata":{"role":"gha-payments"}}
{"mount_path":"auth/jwt-payments/","name":"repo:acme/platform-mono:environment:payments-prod-dr","metadata":{"role":"gha-payments"}}
```

The alias name **is the `sub` claim**. The environment is inside it, so prod and prod-dr are two
identities.

> **Measured gotcha: a login alone is not a client.** In the first attempt the helper only called
> `auth/.../login`. Vault created 4 entities, but `activity/monthly` stayed at `clients: 0` for
> minutes. The count went up only when each token was **used** (here `vault token lookup`). A
> later login-only test on a new `sub` added 1 entity and 0 clients. Real pipelines always use
> their token, so this does not change the real count, but a test that only logs in will under-count.
> Entities and clients are not the same number.
>
> ```bash
> # Reproduce: log in on a new sub without using the token
> env -u VAULT_TOKEN vault write -namespace=$NS -format=json \
>   auth/jwt-payments/login role=gha-payments jwt="$(mkjwt "$(gha payments-prod-login-only)")" \
>   | jq -r '.auth.entity_id'
> clients_now; entities     # entities +1, clients +0
> ```

## 4. Same `sub`, many logins, a fresh JWT each time

```bash
for i in 1 2 3 4 5; do login jwt-payments gha-payments "$(gha payments-prod)"; sleep 1; done | sort | uniq -c
clients_now; entities
```

Hypothesis: still 1 client, because the identity is the claim value, not the token. **Confirmed.**

```text
   5 8401608e-a885-dcc6-1930-7d0906b9a6be      <- same entity 5 times
{"clients":4,...}  4 entities                   <- delta 0
```

New `jti`, new `iat`, new signature: none of it matters. **A pipeline that re-runs is not the
problem.** What raises the count is a new claim value.

## 5. Same `sub` on a second mount

A shared "platform" mount that accepts every `*-prod*` environment:

```bash
jwt_mount jwt-platform
vault write -namespace=$NS auth/jwt-platform/role/gha-any - <<'EOF'
{"role_type":"jwt","user_claim":"sub","bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"glob","bound_claims":{"repository":"acme/platform-mono","environment":"*-prod*"},
 "token_policies":["default"],"token_ttl":"5m"}
EOF

login jwt-platform gha-any "$(gha payments-prod)"
clients_now; entities
```

Hypothesis: 2 entities and 2 clients for the same `sub`. **Confirmed** (+1 entity, +1 client):

```json
{"name":"repo:acme/platform-mono:environment:payments-prod","mount_path":"auth/jwt-payments/","canonical_id":"8401608e-..."}
{"name":"repo:acme/platform-mono:environment:payments-prod","mount_path":"auth/jwt-platform/","canonical_id":"593ec1ac-..."}
```

An alias is looked up by **name plus mount accessor**. Same name on another mount is a new alias,
so a new entity, so a new client. The same applies to a second namespace.

## 6. Change `user_claim` to a claim shared by prod and prod-dr

### 6a. `user_claim=repository` with `claim_mappings`

```bash
jwt_mount jwt-inventory
vault write -namespace=$NS auth/jwt-inventory/role/gha-inventory - <<'EOF'
{"role_type":"jwt","user_claim":"repository","bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"glob","bound_claims":{"repository":"acme/platform-mono","environment":"inventory-prod*"},
 "claim_mappings":{"environment":"environment","sub":"subject"},
 "token_policies":["default"],"token_ttl":"5m"}
EOF

login jwt-inventory gha-inventory "$(gha inventory-prod)"
login jwt-inventory gha-inventory "$(gha inventory-prod-dr)"
clients_now; entities; aliases | grep jwt-inventory
```

Hypothesis: prod and prod-dr collapse to 1 client. **Confirmed** (+1 client, +1 entity, both
logins returned the same `entity_id`):

```json
{"mount_path":"auth/jwt-inventory/","name":"acme/platform-mono",
 "metadata":{"environment":"inventory-prod-dr","role":"gha-inventory",
             "subject":"repo:acme/platform-mono:environment:inventory-prod-dr"}}
```

**The trade-off:** the alias name is now `acme/platform-mono`. It no longer tells you the
environment. `claim_mappings` keeps it for audit, but note what the output shows:

- The **alias metadata is overwritten on every login**. After the prod-dr login it says
  `inventory-prod-dr`; the prod login is no longer visible there.
- The **token metadata** keeps the value per login. It is what ends up in the audit log
  (`auth.metadata`):

  ```json
  {"display_name":"lab-107-auth-jwt-inventory-acme/platform-mono",
   "meta":{"environment":"inventory-prod","role":"gha-inventory",
           "subject":"repo:acme/platform-mono:environment:inventory-prod"}}
  ```

So for "which environment did this", read the audit log or the token metadata, not the entity.
Policies can still tell environments apart with roles and `bound_claims` (one role per
environment on the same mount, same `user_claim`), and the count stays at 1.

> **Note:** with `user_claim=repository`, **every application in the same repository** that logs
> in on that mount shares one identity. That is fine when one repository equals one application.
> In a shared deployment repository it merges different applications into one client, which can be
> too coarse for audit and is not how the docs ask you to identify distinct clients.

### 6b. A custom `app` claim

If the CI system can add a claim (for example a custom claim, or a GitHub `sub` customised with
`include_claim_keys`), use a value that names the application and nothing else:

```bash
jwt_mount jwt-billing
vault write -namespace=$NS auth/jwt-billing/role/gha-billing - <<'EOF'
{"role_type":"jwt","user_claim":"app","bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"glob","bound_claims":{"repository":"acme/platform-mono","environment":"billing-prod*"},
 "claim_mappings":{"environment":"environment"},
 "token_policies":["default"],"token_ttl":"5m"}
EOF

app() { printf '{"sub":"repo:acme/platform-mono:environment:%s","repository":"acme/platform-mono","environment":"%s","app":"billing"}' "$1" "$1"; }
login jwt-billing gha-billing "$(app billing-prod)"
login jwt-billing gha-billing "$(app billing-prod-dr)"
login jwt-billing gha-billing "$(gha billing-prod)"     # token without the app claim
```

**Measured:** +1 client for both environments. The token without the claim is rejected:
`claim "app" not found in token`. A missing `user_claim` never creates an anonymous client; the
login fails.

### 6c. Changing `user_claim` on a live role, mid-month

```bash
vault write -namespace=$NS auth/jwt-orders/role/gha-orders \
  role_type=jwt bound_claims_type=glob user_claim=repository claim_mappings=environment=environment
login jwt-orders gha-orders "$(gha orders-prod)"
login jwt-orders gha-orders "$(gha orders-prod-dr)"
clients_now; clients_by_mount
```

**Measured:** +1 client (`auth/jwt-orders/` went from 2 to 3). The two old `sub` aliases already
counted this month **stay counted**; the new `repository` alias is a new identity. The saving
shows from the next month on.

> **Measured gotcha:** `vault write` on an existing JWT role is **not a merge**. Omitted fields
> fall back to defaults. The first attempt without `role_type=jwt` failed with
> `'allowed_redirect_uris' must be set if 'role_type' is 'oidc' or unspecified.`. With
> `role_type` but without `bound_claims_type`, the type silently went back to `string` and every
> login failed with `claim "environment" does not match any associated bound claim values`.
> `vault patch` returns `405 unsupported operation`. Always send the complete role.

## 7. Manual entity merge: one entity, aliases on two mounts

Pre-create the entity and both aliases **before** the first login:

```bash
jwt_mount jwt-reports
vault write -namespace=$NS auth/jwt-reports/role/gha-reports - <<'EOF'
{"role_type":"jwt","user_claim":"sub","bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"glob","bound_claims":{"repository":"acme/platform-mono","environment":"reports-prod*"},
 "token_policies":["default"],"token_ttl":"5m"}
EOF

REPORTS_ACC=$(vault read -namespace=$NS -field=accessor sys/auth/jwt-reports)
PLATFORM_ACC=$(vault read -namespace=$NS -field=accessor sys/auth/jwt-platform)
ENTITY_ID=$(vault write -namespace=$NS -field=id identity/entity name="reports-prod")
SUB="repo:acme/platform-mono:environment:reports-prod"

vault write -namespace=$NS identity/entity-alias name="$SUB" canonical_id=$ENTITY_ID mount_accessor=$REPORTS_ACC
vault write -namespace=$NS identity/entity-alias name="$SUB" canonical_id=$ENTITY_ID mount_accessor=$PLATFORM_ACC

# Limit: a second alias on the same mount for the same entity
vault write -namespace=$NS identity/entity-alias name="${SUB}-dr" canonical_id=$ENTITY_ID mount_accessor=$REPORTS_ACC
# Error: alias already exists for requested entity and mount accessor

login jwt-reports  gha-reports "$(gha reports-prod)"
login jwt-platform gha-any     "$(gha reports-prod)"
clients_now; entities
vault read -namespace=$NS -format=json identity/entity/id/$ENTITY_ID \
  | jq -c '.data | {name, aliases: [.aliases[] | {name, mount_path}]}'
```

Hypothesis: 1 client across both mounts. **Confirmed** (+1 entity, +1 client; both logins
returned `$ENTITY_ID`):

```json
{"name":"reports-prod","aliases":[
  {"name":"repo:acme/platform-mono:environment:reports-prod","mount_path":"auth/jwt-reports/"},
  {"name":"repo:acme/platform-mono:environment:reports-prod","mount_path":"auth/jwt-platform/"}]}
```

**Limit:** an entity holds **at most one alias per mount**. So you cannot merge prod and prod-dr
into one entity on the same mount with `user_claim=sub`; for that, change `user_claim` (step 6).

### 7b. Merging after the fact does not lower this month

```bash
# The two payments-prod entities from steps 3 and 5 (these logins add no clients)
PAY_ID=$(login jwt-payments gha-payments "$(gha payments-prod)")
PLAT_ID=$(login jwt-platform gha-any "$(gha payments-prod)")
vault write -namespace=$NS identity/entity/merge from_entity_ids=$PLAT_ID to_entity_id=$PAY_ID
login jwt-platform gha-any      "$(gha payments-prod)"
login jwt-payments gha-payments "$(gha payments-prod)"
clients_now; entities

# Try to merge prod-dr into prod on the same mount (fails)
DR_ID=$(login jwt-payments gha-payments "$(gha payments-prod-dr)")
vault write -namespace=$NS identity/entity/merge from_entity_ids=$DR_ID to_entity_id=$PAY_ID
```

**Measured:** entities −1, both logins now resolve to the same entity, but **clients do not drop** (delta 0).
Both entities were already counted this month. Merging prod into prod-dr on the same mount fails
with `toEntity and at least one fromEntity have aliases with the same mount accessor, repeat the
merge request specifying exactly one fromEntity, clashes: ...`.

## 8. HCP Terraform style: one client per workspace

HCP Terraform workload identity tokens carry `terraform_full_workspace`
(`organization:<org>:project:<project>:workspace:<ws>`) and a `sub` that also contains the run
phase. The HCP Terraform docs use `user_claim=terraform_full_workspace`.

```bash
tfc() { local fw="organization:acme:project:Default:workspace:$1"
  printf '{"sub":"%s:run_phase:%s","terraform_full_workspace":"%s","terraform_organization_name":"acme","terraform_workspace_name":"%s","terraform_run_phase":"%s","terraform_run_id":"%s"}' \
    "$fw" "$2" "$fw" "$1" "$2" "$3"; }

jwt_mount jwt-tfc
vault write -namespace=$NS auth/jwt-tfc/role/tfc-workspace - <<'EOF'
{"role_type":"jwt","user_claim":"terraform_full_workspace","bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"glob","bound_claims":{"sub":"organization:acme:project:Default:workspace:*:run_phase:*"},
 "claim_mappings":{"terraform_run_phase":"run_phase","terraform_run_id":"run_id"},
 "token_policies":["default"],"token_ttl":"5m"}
EOF

# 3 workspaces x 2 runs x (plan + apply) = 12 logins
for ws in network-prod database-prod app-prod; do for r in 1 2; do for ph in plan apply; do
  login jwt-tfc tfc-workspace "$(tfc $ws $ph run-$ws-$r)"
done; done; done | sort | uniq -c
clients_now
```

**Measured:** 12 logins, 3 entity ids (4 logins each), **+3 clients**. Plan and apply share the
client because the phase is only in `sub`, not in `terraform_full_workspace`. With `user_claim=sub`
the same runs would be 6 clients.

> **From the HCP Terraform docs:** renaming a workspace changes `terraform_full_workspace`, so
> Vault creates a new identity. Update the alias name in Vault before renaming the workspace.

## 9. Simulation: a per-session identifier explodes the count

> **This is a simulation with JWT, not the AWS auth method.** It shows the same pattern as AWS IAM
> auth with `iam_alias=full_arn`, where the alias is
> `arn:aws:sts::<account>:assumed-role/<role>/<role_session_name>`. If the session name changes
> per run, every run is a new identity. `canonical_arn` (`arn:aws:iam::<account>:role/<role>`) and
> the default `role_id` stay stable.

```bash
jwt_mount jwt-sessions
sess() { printf '{"sub":"arn:aws:sts::111111111111:assumed-role/acme-deployer/%s","role_arn":"arn:aws:iam::111111111111:role/acme-deployer"}' "$1"; }
vault write -namespace=$NS auth/jwt-sessions/role/per-session role_type=jwt user_claim=sub \
  bound_audiences=https://vault.acme.example token_policies=default token_ttl=5m
vault write -namespace=$NS auth/jwt-sessions/role/stable role_type=jwt user_claim=role_arn \
  bound_audiences=https://vault.acme.example token_policies=default token_ttl=5m

for i in 1 2 3 4 5; do login jwt-sessions per-session "$(sess session-$(uuidgen | cut -c1-8))" >/dev/null; done
clients_now     # +5
for i in 1 2 3 4 5; do login jwt-sessions stable "$(sess session-$(uuidgen | cut -c1-8))"; done | sort | uniq -c
clients_now     # +1
```

**Measured:** 5 runs with a per-session identifier = **+5 clients**. The same 5 runs keyed on the
stable role = **+1 client**. A per-session `user_claim` grows the count with every run, without
limit.

## Results table (measured 2026-12-03, deltas against the step 2 baseline)

The lab was run twice in a fresh `lab-107/` (once while writing it, once as written). Both runs
gave the same deltas.

| Step | Action | Δ entities | Δ clients | Lab clients so far |
| --- | --- | --- | --- | --- |
| 2 | Baseline | 0 | 0 | 0 |
| 3 | 2 apps × (prod, prod-dr), 1 mount per app, `user_claim=sub` | +4 | **+4** | 4 |
| 3 (gotcha) | Login on a new `sub`, token never used | +1 | **0** | 4 |
| 4 | Same `sub`, 5 more logins, fresh JWT each time | 0 | **0** | 4 |
| 5 | Same `sub` on a second mount | +1 | **+1** | 5 |
| 6a | `user_claim=repository`, prod + prod-dr | +1 | **+1** | 6 |
| 6b | `user_claim=app` (custom claim), prod + prod-dr | +1 | **+1** | 7 |
| 6c | `user_claim` changed on a live role, prod + prod-dr | +1 | **+1** | 8 |
| 7 | Pre-created entity, aliases on 2 mounts, login via both | +1 | **+1** | 9 |
| 7b | Merge the 2 `payments-prod` entities from steps 3 and 5 | −1 | **0** | 9 |
| 8 | HCP Terraform: 3 workspaces × 4 logins, `user_claim=terraform_full_workspace` | +3 | **+3** | 12 |
| 9 | Simulated per-session `sub`, 5 runs | +5 | **+5** | 17 |
| 9 | Stable claim, 5 runs | +1 | **+1** | 18 |

Final `activity/monthly` by mount for `lab-107/`:
`jwt-sessions 6, jwt-orders 3, jwt-tfc 3, jwt-payments 2, jwt-inventory 1, jwt-platform 1,
jwt-billing 1, jwt-reports 1` (all `entity_clients`, `non_entity_clients: 0`).

## Conclusions (measured)

1. **One client per distinct `user_claim` value, per mount, per month.** With a GitHub-style `sub`
   that contains the environment, `<app>-prod` and `<app>-prod-dr` are **2 clients**.
2. **Re-runs are free.** A new JWT per run (`jti`, `iat`, signature) does not create clients. Only
   a new claim value does.
3. **Mounts multiply.** The same `sub` on two mounts is 2 entities and 2 clients (namespaces the
   same, per the docs).
4. **`user_claim` is the lever.** A claim shared by prod and prod-dr (`repository`, a custom
   `app` claim) halves the count. The cost: the alias name no longer says which environment.
   `claim_mappings` keeps it in the token metadata and the audit log; the alias metadata only
   shows the last login. Pick a claim that names one application, not a whole shared repository.
5. **Pre-created entities work across mounts** (1 client for 2 mounts), limited to one alias per
   mount per entity. Merging later lowers entities, **not** the month's client count.
6. **HCP Terraform with `terraform_full_workspace`** = 1 client per workspace, plan and apply
   included.
7. **Per-session identifiers explode the count** (simulated): +1 client per run. Stable
   identifiers stay at 1.
8. **Changes apply from the moment they are made.** Identities already seen in the month stay
   counted; the effect shows in the next month.
9. A login alone creates the entity; the **client is counted when the token is used**. Use real
   traffic, or use the token, when you test.

## How to read a customer's JWT setup

```bash
# Which JWT mounts exist (repeat per namespace)
vault auth list -namespace=<ns> -detailed | grep -E '^Path|jwt|oidc'

# The mount config (issuer, JWKS / discovery URL, keys)
vault read -namespace=<ns> auth/<mount>/config

# The roles on the mount, then each role. Look at user_claim, bound_claims, claim_mappings.
vault list -namespace=<ns> auth/<mount>/role
vault read -namespace=<ns> auth/<mount>/role/<role>
vault read -namespace=<ns> -field=user_claim auth/<mount>/role/<role>

# What the alias names actually look like (shows if the claim carries env, run or session data)
vault list -namespace=<ns> identity/entity-alias/id
vault read -namespace=<ns> identity/entity-alias/id/<alias_id>

# Clients this month per namespace and mount (root namespace only)
vault read -format=json sys/internal/counters/activity/monthly \
  | jq '.data.by_namespace[] | {ns: .namespace_path,
        mounts: [.mounts[] | {(.mount_path): .counts.clients}] | add}'
```

## Cleanup

```bash
vault namespace delete lab-107
until ! vault namespace list 2>/dev/null | grep -q 'lab-107/'; do sleep 1; done
rm -rf "$LAB_TMP"
unset NS LAB_TMP REPORTS_ACC PLATFORM_ACC ENTITY_ID SUB
```

This removes the mounts, roles, entities and aliases. It does **not** remove the clients already
counted this month.

## Troubleshooting

- `clients` stays at 0 after logins: the tokens were never used. Use each token once (the `login`
  helper runs `vault token lookup`).
- `'allowed_redirect_uris' must be set if 'role_type' is 'oidc' or unspecified.`: the role write
  did not include `role_type=jwt`. A role write replaces omitted fields with defaults.
- `error validating claims: claim "environment" does not match any associated bound claim values`:
  the role was rewritten without `bound_claims_type=glob`, so `orders-prod*` was compared as a
  literal string.
- `claim "app" not found in token`: the JWT does not contain the claim set in `user_claim`.
- `vault patch auth/<mount>/role/<role>` returns `Code: 405 ... unsupported operation`: JWT roles
  do not support PATCH. Read the role, then write it complete.
- `alias already exists for requested entity and mount accessor`: an entity can hold only one
  alias per mount.
- `toEntity and at least one fromEntity have aliases with the same mount accessor ...`: entity
  merge is refused when both entities have an alias on the same mount.
- `vault namespace delete` warning `... nothing to do` on the first run is expected.

## Official HashiCorp documentation

- [Clients and entities (JWT/OIDC: "The presented claims (no default value)", `user_claim`)][clients]
- [Client count calculation][counting]
- [Client count FAQ][faq]
- [Vault 1.19.x client count page][clients-119]
- [Entity-assignment table source, v1.19.x][partial-119] and [v2.x][partial-2x]
- [JWT/OIDC auth method][jwt-docs]
- [JWT/OIDC auth API][jwt-api] ([create role, `user_claim`][jwt-api-role]; [v1.19.x API][jwt-api-119])
- [Identity secrets engine (entities and aliases)][identity]
- [Identity entity API (merge)][entity-api] and [entity alias API][alias-api]
- [`/sys/internal/counters` API][counters]
- [AWS auth API (`iam_alias`: `role_id`, `unique_id`, `canonical_arn`, `full_arn`)][aws-api]
- [HCP Terraform workload identity tokens (claims)][tfc-tokens]
- [HCP Terraform: configure Vault dynamic credentials (`user_claim=terraform_full_workspace`)][tfc-vault]
- [GitHub Actions OIDC reference (`sub` format, `include_claim_keys`)][gha-oidc] (GitHub docs)

[clients]: https://developer.hashicorp.com/vault/docs/concepts/billing/clients
[counting]: https://developer.hashicorp.com/vault/docs/concepts/billing/clients/counting
[faq]: https://developer.hashicorp.com/vault/docs/concepts/billing/clients/faq
[clients-119]: https://developer.hashicorp.com/vault/docs/v1.19.x/concepts/client-count
[partial-119]: https://github.com/hashicorp/web-unified-docs/blob/main/content/vault/v1.19.x/content/partials/authn-names.mdx
[partial-2x]: https://github.com/hashicorp/web-unified-docs/blob/main/content/vault/v2.x/content/partials/authn-names.mdx
[jwt-docs]: https://developer.hashicorp.com/vault/docs/auth/jwt
[jwt-api]: https://developer.hashicorp.com/vault/api-docs/auth/jwt
[jwt-api-role]: https://developer.hashicorp.com/vault/api-docs/auth/jwt#create-update-role
[jwt-api-119]: https://developer.hashicorp.com/vault/api-docs/v1.19.x/auth/jwt
[identity]: https://developer.hashicorp.com/vault/docs/secrets/identity
[entity-api]: https://developer.hashicorp.com/vault/api-docs/secret/identity/entity
[alias-api]: https://developer.hashicorp.com/vault/api-docs/secret/identity/entity-alias
[counters]: https://developer.hashicorp.com/vault/api-docs/system/internal-counters
[aws-api]: https://developer.hashicorp.com/vault/api-docs/auth/aws
[tfc-tokens]: https://developer.hashicorp.com/terraform/cloud-docs/workspaces/dynamic-provider-credentials/workload-identity-tokens
[tfc-vault]: https://developer.hashicorp.com/terraform/cloud-docs/workspaces/dynamic-provider-credentials/vault-configuration
[gha-oidc]: https://docs.github.com/en/actions/reference/security/oidc
