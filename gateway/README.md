# Vaultix transaction gateway

A small JSON-RPC proxy that stops a Solana transaction from being broadcast when
Vaultix advises `block`.

The gateway does **not** hold private keys. A wallet signs the transaction, then
sends only its `sendTransaction` request through this gateway. The gateway asks
Vaultix to simulate it and forwards the request to Solana only when the decision
is `allow` or `warn`.

## Request flow

```text
Wallet --sendTransaction--> Vaultix gateway --simulate--> Vaultix API
                                  |
                     allow/warn --+--sendTransaction--> Solana RPC
                     block ------+--JSON-RPC error----> Wallet
```

## Run locally

```bash
pip install -r gateway/requirements.txt
python -m gateway.server
```

Health check:

```bash
curl http://127.0.0.1:8082/health
```

## Configure

| Variable | Default | Meaning |
|---|---|---|
| `VAULTIX_GATEWAY_HOST` | `0.0.0.0` | Bind address |
| `VAULTIX_GATEWAY_PORT` | `8082` | Gateway port |
| `VAULTIX_GATEWAY_API_URL` | `http://127.0.0.1:8080` | Vaultix API base URL |
| `VAULTIX_GATEWAY_API_KEY` | empty | Optional API key for Vaultix |
| `VAULTIX_GATEWAY_INBOUND_KEY` | empty | Optional `x-api-key` required from callers |
| `SOLANA_RPC_URL` | `https://api.devnet.solana.com` | RPC used after approval |
| `VAULTIX_GATEWAY_TIMEOUT` | `15` | HTTP timeout in seconds |
| `VAULTIX_GATEWAY_FAIL_OPEN` | `false` | If true, allow broadcast when Vaultix is unavailable |

Fail-closed is the default. If Vaultix cannot be reached, the gateway refuses to
broadcast.

For a public deployment, set `VAULTIX_GATEWAY_INBOUND_KEY` and require callers to
send the same value as `x-api-key`. Health checks stay public.

## Wallet setup

Point the wallet’s Solana RPC URL at the gateway, for example:

```text
http://127.0.0.1:8082
```

Only `sendTransaction` is accepted by the gateway. Other RPC methods should stay
pointed directly at Solana RPC or be handled elsewhere.

## Tests

```bash
python3 -m unittest discover -s gateway/tests -v
```

## Limitations

- This is a broadcast gate, not a wallet extension.
- It cannot sign or unsign a transaction.
- `warn` is forwarded by default; add your own policy if you want to block warnings.
- TLS, authentication, and rate limiting should be added before public exposure.
