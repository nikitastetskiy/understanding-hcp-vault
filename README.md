# Understanding How HCP Vault Works

1. [Docker setup](./00-docker/)
2. [Namespaces and auth](./01-namespaces-and-auth/)
3. [Centralized SAML identity with namespace-local authorization](./104-centralized-saml-namespace-authorization/)
4. [Vault audit logging and observability with Elastic](./105-vault-elastic-observability/)
5. [From client count to usage-based billing metrics in Vault 2.x](./106-vault-consumption-billing-metrics/)
6. [How JWT auth creates Vault clients](./107-jwt-client-counting/)
7. [JWT auth and one identity per workload](./108-jwt-auth-workload-identity/)

---

<details>
<summary>In case you want to run Vault locally without Docker</summary>

To begin, we'll set up a Vault development server to support the use cases we'll implement. There are several ways to do this:

## Running Vault Locally in dev mode

Running Vault locally is straightforward. For a detailed explanation or video tutorial, visit the [official guide](https://developer.hashicorp.com/vault/tutorials/get-started/setup).

For convenience and to streamline the learning process, you can start Vault in development mode with a predefined root token by running:

```
vault server -dev -dev-root-token-id=root -dev-tls
```

Running Vault with TLS, even in development, helps simulate a production-like environment and prevents the exposure of sensitive information over unencrypted connections.

To establish trust, you need to import these certificates into your browser or operating system's certificate store.

Also, configure your client applications or the CLI to explicitly trust the Vault server's CA certificate by setting environment variables:

```
export VAULT_ADDR='https://127.0.0.1:8200'
export VAULT_CACERT='/path/to/vault-ca.pem'
```

Replace `/path/to/vault-ca.pem` with the actual path to the Vault CA certificate generated during server startup.

### Stopping the Server

To stop the Vault development server, press `CTRL+C` in the terminal window where the server is running. You can also check this section directly on the [guide](https://developer.hashicorp.com/vault/tutorials/get-started/setup#clean-up).

</details>
