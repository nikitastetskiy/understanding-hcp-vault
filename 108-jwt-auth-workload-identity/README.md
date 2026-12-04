# Lab 108: JWT auth and one identity per workload

This lab shows how the Vault JWT auth method works, step by step, and why each workload (one
pipeline environment, one Terraform workspace) should have **its own identity** in Vault. It covers
what a JWT is, what Vault checks before it trusts one, how a role turns claims into a token with
policies and metadata, and what goes wrong when several workloads share one identity.

```text
 CI system / HCP Terraform                    Vault (namespace lab-108/)
 +------------------------------+             +-----------------------------------------------+
 | signs a JWT for this run     |   login     | auth/<mount>/config  : which issuer, which key |
 | header.claims.signature      | ----------> | auth/<mount>/role/X  : which claims to accept  |
 | sub, environment, workspace  |             |   user_claim     -> entity alias name          |
 +------------------------------+             |   claim_mappings -> alias + token metadata     |
                                              |   token_policies -> what the token may do      |
                                              +-----------------------------------------------+
```

**Executed 2026-12-04** against the existing `vault-local` container (Vault **2.0.2+ent**, raft,
TLS on `127.0.0.1:8200`). All JWTs are signed locally with `openssl` and validated with
`jwt_validation_pubkeys`, so no external identity provider is needed. The org `acme`, the
repository, environments, projects and workspaces are fictional.

## Concepts

| Object | Where | What it decides |
| --- | --- | --- |
| JWT | issued by the CI system for one run | Claims about the workload, signed by the issuer |
| Mount config | `auth/<mount>/config` | **Who is trusted**: issuer (`bound_issuer`) and keys (`jwks_url`, `oidc_discovery_url` or `jwt_validation_pubkeys`) |
| Role | `auth/<mount>/role/<name>` | **Which tokens are accepted and what they get**: `bound_audiences`, `bound_claims`, `user_claim`, `claim_mappings`, `token_policies`, `token_ttl` |
| Entity alias | `identity/entity-alias` | One per distinct `user_claim` value per mount. Its name is the claim value |
| Entity | `identity/entity` | The Vault identity behind the alias. Same alias = same entity on every run |

## Requirements

- The Docker setup in [`00-docker`](../00-docker/), with the Compose environment in `vault/`.
- Vault Enterprise (this run used 2.0.2+ent). Nothing in the JWT steps needs Enterprise except
  namespaces.
- Vault CLI, `jq`, `openssl`, `uuidgen`, `docker` (only for the audit step).

> **Warning:** logins in this lab add clients to the **current month's** count on this cluster
> (5 in this run). Deleting the namespace does not remove them. Run it on a lab or dev license.

All commands start from the repository root and pass `-namespace=lab-108`. Client counters and
audit devices are root-namespace only.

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
export NS=lab-108
vault namespace delete $NS
until ! vault namespace list 2>/dev/null | grep -q "$NS/"; do sleep 1; done
vault namespace create $NS
vault secrets enable -namespace=$NS -path=secret kv-v2

# Scratch dir outside the repo. This key plays the role of the CI system's signing key.
export LAB_TMP="$(mktemp -d)"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$LAB_TMP/signer.key"
openssl pkey -in "$LAB_TMP/signer.key" -pubout -out "$LAB_TMP/signer.pub"
```

On the first run the delete prints `... does not match target path "lab-108/"; nothing to do`.
On a re-run it prints `Namespace deletion has been queued` and the loop waits. Both are expected.

Helpers. `sign` signs claims exactly as given. `mkjwt` adds `iss`, `aud`, `iat`, `nbf`, `exp`
(5 min) and a fresh `jti`, like a real CI run. `login` logs in **and uses the token once** (a
login alone creates the entity but not the client, see lab 107).

```bash
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
b64dec() { local s; s=$(tr '_-' '/+'); while [ $(( ${#s} % 4 )) -ne 0 ]; do s="$s="; done
  printf '%s' "$s" | openssl base64 -d -A; }

# sign '<json claims>' : RS256 JWT with exactly these claims
sign() {
  local h p s
  h=$(printf '{"alg":"RS256","typ":"JWT"}' | b64url)
  p=$(printf '%s' "$1" | b64url)
  s=$(printf '%s.%s' "$h" "$p" | openssl dgst -sha256 -sign "$LAB_TMP/signer.key" | b64url)
  printf '%s.%s.%s' "$h" "$p" "$s"
}

# mkjwt '<json claims>' : defaults first, so the caller can override iss, aud or exp
mkjwt() {
  local now; now=$(date +%s)
  sign "$(jq -c --argjson now "$now" --arg jti "$(uuidgen)" \
    '{iss:"https://token.actions.example.acme", aud:"https://vault.acme.example",
      iat:$now, nbf:$now, exp:($now+300), jti:$jti} + .' <<<"$1")"
}

# token_for <mount> <role> '<claims>' : prints the Vault token
token_for() { env -u VAULT_TOKEN vault write -namespace=$NS -field=token \
  auth/$1/login role=$2 jwt="$(mkjwt "$3")"; }

# login <mount> <role> '<claims>' : uses the token once, prints the entity_id
login() { local t; t=$(token_for "$@") || return 1
  VAULT_TOKEN=$t vault token lookup -namespace=$NS -format=json | jq -r '.data.entity_id'; }

# GitHub Actions style claims: gha <environment> [run_id]
gha() { printf '{"sub":"repo:acme/platform-deploy:environment:%s","repository":"acme/platform-deploy","environment":"%s","workflow":"deploy","run_id":"%s"}' "$1" "$1" "${2:-1001}"; }

# HCP Terraform style claims: tfc <workspace> <plan|apply>
tfc() { local fw="organization:acme:project:networking:workspace:$1"
  printf '{"iss":"https://tfc.example.acme","sub":"%s:run_phase:%s","terraform_organization_name":"acme","terraform_project_name":"networking","terraform_workspace_name":"%s","terraform_full_workspace":"%s","terraform_run_phase":"%s"}' \
    "$fw" "$2" "$1" "$fw" "$2"; }

# jwt_mount <path> <issuer> : a JWT mount that trusts the local key
jwt_mount() {
  vault auth enable -namespace=$NS -path=$1 jwt
  vault write -namespace=$NS auth/$1/config \
    jwt_validation_pubkeys=@"$LAB_TMP/signer.pub" bound_issuer="$2"
}

# Clients this month per mount in lab-108/ (root namespace endpoint)
clients_by_mount() { vault read -format=json sys/internal/counters/activity/monthly \
  | jq -c '.data.by_namespace[]? | select(.namespace_path=="lab-108/")
           | [.mounts[] | {(.mount_path): .counts.clients}] | add'; }
```

Baseline: `clients_by_mount` prints nothing (the new namespace has no clients yet).

## 3. Anatomy of a JWT

```bash
JWT=$(mkjwt "$(gha payments-prod 1001)")
echo "$JWT" | tr '.' '\n' | awk '{print "part " NR ": " length($0) " chars"}'
cut -d. -f1 <<<"$JWT" | b64dec | jq -c .     # header
cut -d. -f2 <<<"$JWT" | b64dec | jq .        # claims (payload)

# Part 3 is the signature over "header.payload". Anyone with the PUBLIC key can check it.
printf '%s' "${JWT%.*}" > "$LAB_TMP/signed.txt"
cut -d. -f3 <<<"$JWT" | b64dec > "$LAB_TMP/sig.bin"
openssl dgst -sha256 -verify "$LAB_TMP/signer.pub" -signature "$LAB_TMP/sig.bin" "$LAB_TMP/signed.txt"
```

**Measured:**

```text
part 1: 36 chars
part 2: 450 chars
part 3: 342 chars
{"alg":"RS256","typ":"JWT"}
{
  "iss": "https://token.actions.example.acme",
  "aud": "https://vault.acme.example",
  "iat": 1796...,  "nbf": 1796...,  "exp": 1796... (iat + 300),
  "jti": "5A1F...",
  "sub": "repo:acme/platform-deploy:environment:payments-prod",
  "repository": "acme/platform-deploy",
  "environment": "payments-prod",
  "workflow": "deploy",
  "run_id": "1001"
}
Verified OK
```

A JWT is three base64url strings joined by dots: **header** (algorithm), **claims** (who the
workload is, who it is for, when it expires) and **signature**. The claims were decoded with `jq`
and no key at all: a JWT is **signed, not encrypted**. Anyone who holds it can read it, and
anyone who holds it can use it until `exp`. That is why CI tokens are short-lived and must never
contain secrets.

## 4. Config vs role

The **config** says whom the mount trusts. The **role** says which of those tokens it accepts and
what they get.

```bash
jwt_mount jwt-ci https://token.actions.example.acme
vault read -namespace=$NS -format=json auth/jwt-ci/config \
  | jq -c '.data | {bound_issuer, jwks_url, oidc_discovery_url, default_role,
                    jwt_validation_pubkeys: (.jwt_validation_pubkeys | map(.[0:26] + "..."))}'

vault policy write -namespace=$NS payments-deploy - <<'EOF'
path "secret/data/payments/*" { capabilities = ["create", "read", "update"] }
EOF

vault write -namespace=$NS auth/jwt-ci/role/payments-prod - <<'EOF'
{"role_type":"jwt","user_claim":"sub",
 "bound_audiences":["https://vault.acme.example"],
 "bound_claims":{"repository":"acme/platform-deploy","environment":"payments-prod"},
 "claim_mappings":{"environment":"environment","workflow":"workflow"},
 "token_policies":["payments-deploy"],"token_ttl":"5m"}
EOF
vault read -namespace=$NS -format=json auth/jwt-ci/role/payments-prod \
  | jq -c '.data | {role_type, user_claim, bound_audiences, bound_claims_type, bound_claims,
                    claim_mappings, token_policies, token_ttl, clock_skew_leeway}'
```

**Measured:**

```json
{"bound_issuer":"https://token.actions.example.acme","jwks_url":"","oidc_discovery_url":"","default_role":"",
 "jwt_validation_pubkeys":["-----BEGIN PUBLIC KEY-----\nMI..."]}
{"role_type":"jwt","user_claim":"sub","bound_audiences":["https://vault.acme.example"],
 "bound_claims_type":"string","bound_claims":{"environment":"payments-prod","repository":"acme/platform-deploy"},
 "claim_mappings":{"environment":"environment","workflow":"workflow"},
 "token_policies":["payments-deploy"],"token_ttl":300,"clock_skew_leeway":0}
```

The config holds **only public material**: the issuer and a public key (a real setup uses
`oidc_discovery_url` or `jwks_url` so keys rotate automatically). Nothing secret is shared
between the CI system and Vault. One config per issuer, many roles per config.

## 5. What Vault rejects

Each line sends one bad token to the role from step 4 and prints only the error.

```bash
reject() { env -u VAULT_TOKEN vault write -namespace=$NS -field=token \
  auth/jwt-ci/login role=payments-prod jwt="$1" 2>&1 | grep -E '^[[:space:]]*\*' || echo ACCEPTED; }
now=$(date +%s)
GOOD=$(mkjwt "$(gha payments-prod)")

# a) tampered claims: change environment, keep the original signature
TAMPERED="${GOOD%%.*}.$(cut -d. -f2 <<<"$GOOD" | b64dec | jq -c '.environment="billing-prod"' | b64url).${GOOD##*.}"
reject "$TAMPERED"
# b) expired: exp 5 minutes ago
reject "$(mkjwt "$(gha payments-prod | jq -c --argjson n $now '.iat=($n-600)|.nbf=($n-600)|.exp=($n-300)')")"
# c) wrong audience (a token meant for another system)
reject "$(mkjwt "$(gha payments-prod | jq -c '.aud="https://other.example"')")"
# d) wrong issuer
reject "$(mkjwt "$(gha payments-prod | jq -c '.iss="https://untrusted.example"')")"
# e) valid token from the billing-prod pipeline, sent to the payments-prod role
reject "$(mkjwt "$(gha billing-prod)")"
# f) no sub claim (the role's user_claim)
reject "$(mkjwt "$(gha payments-prod | jq -c 'del(.sub)')")"
# g) a token with "alg":"none" and no signature
reject "$(printf '{"alg":"none","typ":"JWT"}' | b64url).$(cut -d. -f2 <<<"$GOOD")."
```

**Measured:**

| Case | Error returned by Vault |
| --- | --- |
| a) tampered claims | `error validating token: error verifying token signature: no known key successfully validated the token signature` |
| b) expired | `error validating token: invalid expiration time (exp) claim: token is expired` |
| c) wrong audience | `error validating token: invalid audience (aud) claim: audience claim does not match any expected audience` |
| d) wrong issuer | `error validating token: invalid issuer (iss) claim` |
| e) `bound_claims` mismatch | `error validating claims: claim "environment" does not match any associated bound claim values` |
| f) no `user_claim` | `claim "sub" not found in token` |
| g) `alg: none` | `error validating token: error verifying token signature: no known key successfully validated the token signature` |

The order of checks is: signature, then time (`exp`, `nbf`), audience, issuer, then the role's
`bound_claims`, then `user_claim`. Changing one character in the claims breaks the signature. A
perfectly valid token from another environment still fails at `bound_claims`.

> **Measured gotcha: clock skew leeway.** With the default `clock_skew_leeway` (0 means 60 s), a
> token that expired 50 s ago was **accepted**; 70 s ago was rejected. A token signed with `iat`
> but **no `exp`** was also accepted: Vault then treats it as valid until `iat` +
> `expiration_leeway` (default 150 s). Tight roles set `clock_skew_leeway`, and the issuer should
> always set `exp`.
>
> ```bash
> now=$(date +%s)
> reject "$(mkjwt "$(gha payments-prod | jq -c --argjson n $now '.iat=($n-600)|.nbf=($n-600)|.exp=($n-50)')")"   # ACCEPTED
> reject "$(mkjwt "$(gha payments-prod | jq -c --argjson n $now '.iat=($n-600)|.nbf=($n-600)|.exp=($n-70)')")"   # token is expired
> reject "$(sign "$(mkjwt "$(gha payments-prod)" | cut -d. -f2 | b64dec | jq -c 'del(.exp)')")"                  # ACCEPTED
> ```

## 6. A successful login, end to end

```bash
T=$(token_for jwt-ci payments-prod "$(gha payments-prod 1001)")
VAULT_TOKEN=$T vault token lookup -namespace=$NS -format=json \
  | jq -c '.data | {display_name, policies, entity_id, meta, ttl}'

# The token can do what its policy says, and nothing else
VAULT_TOKEN=$T vault kv put -namespace=$NS secret/payments/release version=1.4.2 >/dev/null && echo "write payments OK"
VAULT_TOKEN=$T vault kv get -namespace=$NS secret/billing/release 2>&1 | grep 'permission denied'

# The identity behind the token
EID=$(VAULT_TOKEN=$T vault token lookup -namespace=$NS -format=json | jq -r .data.entity_id)
vault read -namespace=$NS -format=json identity/entity/id/$EID \
  | jq -c '.data | {name, aliases: [.aliases[] | {name, mount_path, metadata}]}'

# A second pipeline run: new run_id, new jti, new signature
echo "$EID"; login jwt-ci payments-prod "$(gha payments-prod 1002)"
clients_by_mount
```

**Measured:**

```json
{"display_name":"lab-108-auth-jwt-ci-repo:acme/platform-deploy:environment:payments-prod",
 "policies":["default","payments-deploy"],"entity_id":"6326d182-...",
 "meta":{"environment":"payments-prod","role":"payments-prod","workflow":"deploy"},"ttl":299}
write payments OK
	* permission denied
{"name":"entity_03e386e3","aliases":[{"name":"repo:acme/platform-deploy:environment:payments-prod",
 "mount_path":"auth/jwt-ci/","metadata":{"environment":"payments-prod","role":"payments-prod","workflow":"deploy"}}]}
6326d182-...
6326d182-...
{"auth/jwt-ci/":1}
```

- `user_claim=sub` made the **alias name** the `sub` value. The entity is created on the first
  login and found again on every later login with the same `sub` on this mount.
- `claim_mappings` copied `environment` and `workflow` into the **token metadata** and the
  **alias metadata**. Vault adds `role` itself (the key `role` is reserved).
- `token_policies` decided what the token can do; the 5 min `token_ttl` limits a leaked token.
- The second run (new `run_id`, new `jti`) returned **the same entity**. One workload, one
  identity, however often it runs: 1 client.

## 7. HCP Terraform style: one identity per workspace

HCP Terraform workload identity tokens carry the organization, project and workspace, and a
`sub` that also contains the run phase. The HCP Terraform docs use
`user_claim=terraform_full_workspace`. One role and **one templated policy** serve every
workspace: the policy path is filled in from the alias metadata of the identity that logs in.

```bash
jwt_mount jwt-tfc https://tfc.example.acme
TFC_ACC=$(vault read -namespace=$NS -field=accessor sys/auth/jwt-tfc); echo $TFC_ACC

vault write -namespace=$NS auth/jwt-tfc/role/tfc-workspace - <<'EOF'
{"role_type":"jwt","user_claim":"terraform_full_workspace",
 "bound_audiences":["https://vault.acme.example"],
 "bound_claims":{"terraform_organization_name":"acme","terraform_project_name":"networking"},
 "claim_mappings":{"terraform_workspace_name":"workspace","terraform_run_phase":"run_phase"},
 "token_policies":["tf-per-workspace"],"token_ttl":"20m"}
EOF

vault policy write -namespace=$NS tf-per-workspace - <<EOF
path "secret/data/tf/{{identity.entity.aliases.$TFC_ACC.metadata.workspace}}/*" {
  capabilities = ["read"]
}
EOF

for ws in vpc-prod dns-prod; do vault kv put -namespace=$NS secret/tf/$ws/creds owner=$ws >/dev/null; done

VPC_T=$(token_for jwt-tfc tfc-workspace "$(tfc vpc-prod plan)")
DNS_T=$(token_for jwt-tfc tfc-workspace "$(tfc dns-prod plan)")
for t in $VPC_T $DNS_T; do VAULT_TOKEN=$t vault token lookup -namespace=$NS -format=json | jq -c '.data | {entity_id, meta}'; done
reads() { printf '%s token reads %s: ' $1 $3
  VAULT_TOKEN=$2 vault kv get -namespace=$NS -field=owner secret/tf/$3/creds 2>&1 | grep -oE 'permission denied|.*-prod$'; }
for ws in vpc-prod dns-prod; do reads vpc-prod $VPC_T $ws; reads dns-prod $DNS_T $ws; done

# plan and apply of the same workspace
for ph in plan apply; do login jwt-tfc tfc-workspace "$(tfc vpc-prod $ph)"; done
clients_by_mount
```

**Measured:**

```text
auth_jwt_520e93d4
{"entity_id":"d6979636-...","meta":{"role":"tfc-workspace","run_phase":"plan","workspace":"vpc-prod"}}
{"entity_id":"d6ecdcb2-...","meta":{"role":"tfc-workspace","run_phase":"plan","workspace":"dns-prod"}}
vpc-prod token reads vpc-prod: vpc-prod
dns-prod token reads vpc-prod: permission denied
vpc-prod token reads dns-prod: permission denied
dns-prod token reads dns-prod: dns-prod
d6979636-...
d6979636-...
{"auth/jwt-tfc/":2,"auth/jwt-ci/":1}
```

- Two workspaces = **two entities**. Each token reads **only its own** path and is denied on the
  other one.
- Plan and apply of `vpc-prod` share **one entity**: the phase is only in `sub`, not in
  `terraform_full_workspace`. It is still visible as `run_phase` in the token metadata.
- Cost of the per-workspace design: **+2 clients** on `auth/jwt-tfc/` (one per workspace).
- The template uses the **mount accessor**, so the policy only trusts metadata written by this
  mount. A new workspace needs no new policy and no new role, only its secrets under its name.

## 8. The coarser alternative: one identity per project

Same tokens, same claim mappings, but `user_claim=terraform_project_name`. Both workspaces are in
project `networking`, so they become one identity.

```bash
jwt_mount jwt-tfc-project https://tfc.example.acme
PROJ_ACC=$(vault read -namespace=$NS -field=accessor sys/auth/jwt-tfc-project)

# The same templated policy, pointed at this mount
vault policy write -namespace=$NS tf-per-workspace-project - <<EOF
path "secret/data/tf/{{identity.entity.aliases.$PROJ_ACC.metadata.workspace}}/*" {
  capabilities = ["read"]
}
EOF
vault write -namespace=$NS auth/jwt-tfc-project/role/tfc-project - <<'EOF'
{"role_type":"jwt","user_claim":"terraform_project_name",
 "bound_audiences":["https://vault.acme.example"],
 "bound_claims":{"terraform_organization_name":"acme","terraform_project_name":"networking"},
 "claim_mappings":{"terraform_workspace_name":"workspace","terraform_run_phase":"run_phase"},
 "token_policies":["tf-per-workspace-project"],"token_ttl":"20m"}
EOF

caps() { for ws in vpc-prod dns-prod; do
  printf '  %s: %s\n' $ws "$(VAULT_TOKEN=$1 vault token capabilities -namespace=$NS secret/data/tf/$ws/creds)"; done; }

VPC_P=$(token_for jwt-tfc-project tfc-project "$(tfc vpc-prod plan)")
echo "vpc-prod token, right after its own login:"; caps $VPC_P

DNS_P=$(token_for jwt-tfc-project tfc-project "$(tfc dns-prod apply)")
for t in $VPC_P $DNS_P; do VAULT_TOKEN=$t vault token lookup -namespace=$NS -format=json | jq -c '.data | {entity_id, meta}'; done
PID=$(VAULT_TOKEN=$DNS_P vault token lookup -namespace=$NS -format=json | jq -r .data.entity_id)
vault read -namespace=$NS -format=json identity/entity/id/$PID | jq -c '.data.aliases[] | {name, metadata}'

echo "the SAME vpc-prod token (still valid), after dns-prod logged in:"; caps $VPC_P
VAULT_TOKEN=$VPC_P vault kv get -namespace=$NS -field=owner secret/tf/dns-prod/creds; echo
clients_by_mount
```

**Measured:**

```text
vpc-prod token, right after its own login:
  vpc-prod: read
  dns-prod: deny
{"entity_id":"b1691780-...","meta":{"role":"tfc-project","run_phase":"plan","workspace":"vpc-prod"}}
{"entity_id":"b1691780-...","meta":{"role":"tfc-project","run_phase":"apply","workspace":"dns-prod"}}
{"name":"networking","metadata":{"role":"tfc-project","run_phase":"apply","workspace":"dns-prod"}}
the SAME vpc-prod token (still valid), after dns-prod logged in:
  vpc-prod: deny
  dns-prod: read
dns-prod
{"auth/jwt-tfc/":2,"auth/jwt-ci/":1,"auth/jwt-tfc-project/":1}
```

- Both workspaces got the **same entity**. The alias is named `networking`, and its metadata
  shows **only the last login** (`dns-prod`, `apply`).
- The templated policy is resolved **on every request** from the entity's current alias metadata,
  not from the token. So when `dns-prod` logged in, the **still-valid `vpc-prod` token lost access
  to its own secret and gained read on `dns-prod`'s**. With concurrent runs in one project, who can
  read what depends on who logged in last.
- The token metadata (`meta`) still says `vpc-prod`, so the audit log keeps the right workspace,
  but the **authorization** follows the shared entity.
- Cost: **+1 client** instead of 2. That is the only thing this design saves.

The usual way to make a shared identity "work" is a project-level policy without a template:

```bash
vault policy write -namespace=$NS tf-networking-project - <<'EOF'
path "secret/data/tf/*" { capabilities = ["read"] }
EOF
vault write -namespace=$NS auth/jwt-tfc-project/role/tfc-project-static - <<'EOF'
{"role_type":"jwt","user_claim":"terraform_project_name",
 "bound_audiences":["https://vault.acme.example"],
 "bound_claims":{"terraform_organization_name":"acme","terraform_project_name":"networking"},
 "claim_mappings":{"terraform_workspace_name":"workspace","terraform_run_phase":"run_phase"},
 "token_policies":["tf-networking-project"],"token_ttl":"20m"}
EOF
VPC_S=$(token_for jwt-tfc-project tfc-project-static "$(tfc vpc-prod plan)")
for ws in vpc-prod dns-prod; do printf 'vpc-prod reads %s: ' $ws
  VAULT_TOKEN=$VPC_S vault kv get -namespace=$NS -field=owner secret/tf/$ws/creds; echo; done
clients_by_mount
```

**Measured:** `vpc-prod reads vpc-prod: vpc-prod`, `vpc-prod reads dns-prod: dns-prod`, and the
client count on `auth/jwt-tfc-project/` stays at 1. Every workspace in the project can read every
other workspace's secrets. **Fewer identities means coarser permissions**: least privilege per
workspace is no longer possible.

## 9. Separate identities for prod and DR

Two roles on the same mount, one per environment, each pinned with `bound_claims`. Prod deploys;
DR only reads.

```bash
vault policy write -namespace=$NS payments-dr-readonly - <<'EOF'
path "secret/data/payments/*" { capabilities = ["read"] }
EOF
vault write -namespace=$NS auth/jwt-ci/role/payments-prod-dr - <<'EOF'
{"role_type":"jwt","user_claim":"sub",
 "bound_audiences":["https://vault.acme.example"],
 "bound_claims":{"repository":"acme/platform-deploy","environment":"payments-prod-dr"},
 "claim_mappings":{"environment":"environment","workflow":"workflow"},
 "token_policies":["payments-dr-readonly"],"token_ttl":"5m"}
EOF

PROD_T=$(token_for jwt-ci payments-prod    "$(gha payments-prod 2001)")
DR_T=$(token_for jwt-ci payments-prod-dr "$(gha payments-prod-dr 2002)")
for t in $PROD_T $DR_T; do
  VAULT_TOKEN=$t vault token lookup -namespace=$NS -format=json | jq -c '.data | {policies, entity_id, env: .meta.environment}'
  VAULT_TOKEN=$t vault token capabilities -namespace=$NS secret/data/payments/release
done
VAULT_TOKEN=$DR_T vault kv put -namespace=$NS secret/payments/release version=9.9.9 2>&1 | grep 'permission denied'

# The DR pipeline asking for the prod role
token_for jwt-ci payments-prod "$(gha payments-prod-dr 2003)" 2>&1 | grep '\*'
clients_by_mount
```

**Measured:**

```text
{"policies":["default","payments-deploy"],"entity_id":"6326d182-...","env":"payments-prod"}
create, read, update
{"policies":["default","payments-dr-readonly"],"entity_id":"fff481ad-...","env":"payments-prod-dr"}
read
	* permission denied
* error validating claims: claim "environment" does not match any associated bound claim values
{"auth/jwt-tfc/":2,"auth/jwt-ci/":2,"auth/jwt-tfc-project/":1}
```

Each token carries **only its own policies**. The DR pipeline cannot write, and cannot borrow the
prod role. Prod reused the entity from step 6. Two environments = two entities = 2 clients on
`auth/jwt-ci/`, and each has its own alias name, so every audit entry and every entity says which
environment acted.

## 10. Traceability in the audit log

A file audit device at a unique root path, writing inside the container's `/tmp`.

```bash
vault audit enable -path=lab-108-file file file_path=/tmp/lab-108-audit.log

T=$(token_for jwt-ci payments-prod "$(gha payments-prod 3001)")
VAULT_TOKEN=$T vault kv get -namespace=$NS -field=version secret/payments/release; echo

docker exec vault-local cat /tmp/lab-108-audit.log | jq -c 'select(.type=="response")
  | select(.request.path=="auth/jwt-ci/login" or .request.path=="secret/data/payments/release")
  | {path: .request.path, op: .request.operation, display_name: .auth.display_name,
     entity_id: .auth.entity_id, policies: .auth.policies, metadata: .auth.metadata}'
docker exec vault-local cat /tmp/lab-108-audit.log | jq -c 'select(.type=="request" and .request.path=="auth/jwt-ci/login")
  | .request.data | map_values(.[0:20])'

vault audit disable lab-108-file
docker exec vault-local rm -f /tmp/lab-108-audit.log
```

**Measured:**

```json
{"path":"auth/jwt-ci/login","op":"update","display_name":"lab-108-auth-jwt-ci-repo:acme/platform-deploy:environment:payments-prod",
 "entity_id":"6326d182-...","policies":["default","payments-deploy"],
 "metadata":{"environment":"payments-prod","role":"payments-prod","workflow":"deploy"}}
{"path":"secret/data/payments/release","op":"read","display_name":"lab-108-auth-jwt-ci-repo:acme/platform-deploy:environment:payments-prod",
 "entity_id":"6326d182-...","policies":["default","payments-deploy"],
 "metadata":{"environment":"payments-prod","role":"payments-prod","workflow":"deploy"}}
{"jwt":"hmac-sha256:...","role":"hmac-sha256:..."}
```

Every request made with the token carries the alias name (`display_name`), the entity and the
`claim_mappings` metadata. With one identity per workload, an audit search for one entity or one
`sub` returns exactly that workload's activity. The JWT itself and the client token are stored
only as HMACs.

## 11. How to review your own JWT setup

```bash
# Which JWT mounts exist, with their accessors (repeat per namespace)
vault auth list -namespace=<ns> -detailed | grep -E '^Path|jwt|oidc'

# Who the mount trusts
vault read -namespace=<ns> auth/<mount>/config

# Each role: what it accepts and what it gives
vault list -namespace=<ns> auth/<mount>/role
vault read -namespace=<ns> -format=json auth/<mount>/role/<role> \
  | jq '.data | {user_claim, bound_audiences, bound_claims_type, bound_claims, claim_mappings,
                 token_policies, token_ttl, clock_skew_leeway}'

# The policies those roles attach (look for templates and wide globs)
vault policy read -namespace=<ns> <policy>

# What the identities actually look like (one alias per workload is the goal)
vault list -namespace=<ns> -detailed identity/entity-alias/id

# Clients this month per namespace and mount (root namespace only)
vault read -format=json sys/internal/counters/activity/monthly \
  | jq '.data.by_namespace[] | {ns: .namespace_path,
        mounts: [.mounts[] | {(.mount_path): .counts.clients}] | add}'
```

Questions to answer for each role: does `user_claim` name **one workload** (not a run, not a
whole project)? Do `bound_audiences` and `bound_claims` pin the issuer's org and the environment?
Do the policies give that workload only its own paths?

## Results table (measured 2026-12-04, fresh `lab-108/`)

| Step | What was tested | Result | Clients (mount) |
| --- | --- | --- | --- |
| 3 | Decode a JWT without any key | Header and claims readable; signature verifies with the public key | 0 |
| 4 | Config vs role | Config holds issuer + public key only; role holds the rules | 0 |
| 5 | Tampered, expired, wrong `aud`, wrong `iss`, wrong env, no `sub`, `alg: none` | All 7 rejected, each with its own error | 0 |
| 5 (gotcha) | `exp` 50 s ago / no `exp` | Accepted (60 s skew leeway / 150 s implied expiry) | 0 |
| 6 | GitHub-style login, `user_claim=sub`, 2 runs | Same entity both runs; policy enforced | `jwt-ci` 1 |
| 7 | HCP Terraform, `user_claim=terraform_full_workspace`, 2 workspaces | Each reads only its own secret; plan + apply = 1 entity | `jwt-tfc` 2 |
| 8 | `user_claim=terraform_project_name`, templated policy | 1 shared entity; the live `vpc-prod` token flipped to `dns-prod`'s path after `dns-prod` logged in | `jwt-tfc-project` 1 |
| 8 | Same, project-level policy | `vpc-prod` reads `dns-prod`'s secret | `jwt-tfc-project` 1 |
| 9 | Prod and DR roles on one mount | Prod `create, read, update`; DR `read`; DR denied the prod role | `jwt-ci` 2 |
| 10 | Audit device | Login and secret read carry alias name, entity and metadata | `jwt-ci` 2 (no change) |

Final `clients_by_mount`: `{"auth/jwt-ci/":2,"auth/jwt-tfc/":2,"auth/jwt-tfc-project/":1}`.

## Conclusions (measured)

1. **A JWT is signed, not encrypted.** Anyone can read its claims; only the issuer's key can
   produce a valid signature. Vault needs only public material to verify it.
2. **Config = whom to trust, role = what to accept and grant.** Vault checked the signature,
   `exp`, audience, issuer, `bound_claims` and `user_claim`, and refused each bad token with a
   specific error.
3. **`user_claim` is the identity.** Its value becomes the alias name; the same value on later
   runs returns the same entity. Re-runs do not create new identities.
4. **One identity per workload gives per-workload permissions with one role and one policy.**
   The templated policy gave each workspace only its own path, and new workspaces need no new
   policy.
5. **Sharing an identity breaks that.** With `user_claim=terraform_project_name` the alias
   metadata was overwritten by the last login, and a still-valid token's access **moved to another
   workspace's path**. The only stable alternative is a project-wide policy, which lets every
   workspace read every other workspace's secrets.
6. **Separate identities let you give different permissions** (prod write, DR read) and show in
   audit and in identity which environment acted.
7. **The trade-off is honest and small:** per workspace = 2 clients, per project = 1 client, for
   the same two workspaces. Lowering granularity saves clients and costs least privilege and
   traceability.

## Cleanup

```bash
vault audit list | grep -q lab-108-file && vault audit disable lab-108-file
vault namespace delete lab-108
until ! vault namespace list 2>/dev/null | grep -q 'lab-108/'; do sleep 1; done
rm -rf "$LAB_TMP"
unset NS LAB_TMP JWT GOOD TAMPERED T EID TFC_ACC PROJ_ACC PID VPC_T DNS_T VPC_P DNS_P VPC_S PROD_T DR_T now
```

This removes the mounts, roles, policies, secrets, entities and aliases. It does **not** remove
the clients already counted this month.

## Troubleshooting

- `no known key successfully validated the token signature`: the token was changed after signing,
  is signed with another key, or uses `alg: none`. Check the mount's `jwks_url`,
  `oidc_discovery_url` or `jwt_validation_pubkeys`.
- `invalid issuer (iss) claim`: `bound_issuer` in the config does not equal the token's `iss`
  exactly (scheme and trailing slash included).
- `audience claim does not match any expected audience`: the CI job requested a different `aud`
  than the role's `bound_audiences`.
- `claim "environment" does not match any associated bound claim values`: the token is valid but
  for another workload. With patterns like `payments-*`, set `bound_claims_type=glob`.
- `claim "sub" not found in token`: the token lacks the claim named in `user_claim`.
- `invalid expiration time (exp) claim: token is expired`: the token is older than `exp` plus
  the clock skew leeway (60 s by default). Get a fresh token per job step.
- A templated policy denies everything: the alias metadata key does not exist (check
  `claim_mappings`) or the accessor in the template is from another mount. Check with
  `vault token capabilities <path>` using the workload's token.
- Access changes for a token that did not change: the identity is shared with another workload
  and its alias metadata was overwritten (step 8).
- `vault namespace delete` warning `... nothing to do` on the first run is expected.

## Vault 1.19.x vs 2.x (docs only, not run on 1.19.x)

Compared in the `hashicorp/web-unified-docs` sources for `v1.19.x` and `v2.x`:

- **Templated policies:** the *Templated policies* section of the policies page is identical
  (same parameters, including `identity.entity.aliases.<mount accessor>.metadata.<key>`).
- **JWT role parameters:** the *Create/Update role* section of the JWT API page is identical.
  The 2.x page adds `fetch_groups` (config) and `distributed_claim_access_token` (login) for
  fetching groups from the identity provider's API, which this lab does not use.
- **JWT auth docs:** *Bound claims* and *Claims as metadata* are identical.

So the design in this lab applies the same way on 1.19.x according to the docs. This run used
2.0.2+ent only.

## Official documentation

- [JWT/OIDC auth method][jwt-docs]: [bound claims][jwt-bound], [claims as metadata][jwt-meta]
  ([v1.19.x][jwt-docs-119])
- [JWT/OIDC auth API][jwt-api]: [create/update role][jwt-api-role] (`user_claim`,
  `claim_mappings`, leeways) ([v1.19.x][jwt-api-119])
- [Policies: templated policies][tpl] ([v1.19.x][tpl-119]) and the
  [policy templating tutorial][tpl-tut]
- [Identity secrets engine][identity] and [entity alias API][alias-api]
- [File audit device][audit-file]
- [Clients and entities][clients] and the [`/sys/internal/counters` API][counters]
- [HCP Terraform workload identity tokens][tfc-tokens] and
  [Vault configuration for dynamic credentials][tfc-vault]
- [GitHub Actions OIDC reference][gha-oidc] (GitHub docs)

[jwt-docs]: https://developer.hashicorp.com/vault/docs/auth/jwt
[jwt-bound]: https://developer.hashicorp.com/vault/docs/auth/jwt#bound-claims
[jwt-meta]: https://developer.hashicorp.com/vault/docs/auth/jwt#claims-as-metadata
[jwt-docs-119]: https://developer.hashicorp.com/vault/docs/v1.19.x/auth/jwt
[jwt-api]: https://developer.hashicorp.com/vault/api-docs/auth/jwt
[jwt-api-role]: https://developer.hashicorp.com/vault/api-docs/auth/jwt#create-update-role
[jwt-api-119]: https://developer.hashicorp.com/vault/api-docs/v1.19.x/auth/jwt
[tpl]: https://developer.hashicorp.com/vault/docs/concepts/policies#templated-policies
[tpl-119]: https://developer.hashicorp.com/vault/docs/v1.19.x/concepts/policies#templated-policies
[tpl-tut]: https://developer.hashicorp.com/vault/tutorials/policies/policy-templating
[identity]: https://developer.hashicorp.com/vault/docs/secrets/identity
[alias-api]: https://developer.hashicorp.com/vault/api-docs/secret/identity/entity-alias
[audit-file]: https://developer.hashicorp.com/vault/docs/audit/file
[clients]: https://developer.hashicorp.com/vault/docs/concepts/billing/clients
[counters]: https://developer.hashicorp.com/vault/api-docs/system/internal-counters
[tfc-tokens]: https://developer.hashicorp.com/terraform/cloud-docs/workspaces/dynamic-provider-credentials/workload-identity-tokens
[tfc-vault]: https://developer.hashicorp.com/terraform/cloud-docs/workspaces/dynamic-provider-credentials/vault-configuration
[gha-oidc]: https://docs.github.com/en/actions/reference/security/oidc
