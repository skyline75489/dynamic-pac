# Dynamic PAC

Dynamic PAC serves browser Proxy Auto-Config (PAC) files and runs an HTTP forward proxy for clients that don't read PAC files. The two services share data sources but are configured independently.

- **PAC server (`8080`)**: Set a browser or OS automatic proxy configuration URL to `http://<server>:8080/proxy.pac`. The client evaluates the PAC and connects directly or to the upstream listed in it.
- **Forward proxy (`8888`)**: Point curl or another HTTP proxy client to `http://<server>:8888`. The server routes plain HTTP, HTTPS via `CONNECT`, and WebSocket upgrades directly or through a SOCKS5 or HTTP upstream.

The forward proxy has no client authentication and binds to all IPv4 interfaces, even when `LISTEN_HOST` restricts the PAC server. Only make it reachable from trusted clients; don't expose it to the public Internet.

## Quick start

From the repository root, using Python 3.13:

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt

export REMOTE_PAC_URL='https://raw.githubusercontent.com/petronny/gfwlist2pac/refs/heads/master/gfwlist.pac'
export PAC_PROXY='DIRECT;'
LISTEN_HOST=127.0.0.1 python app.py
```

`DIRECT;` lets you try both services without running an upstream proxy. To use one, set `PAC_PROXY` to a chain such as `SOCKS5 proxy.example.net:1080; PROXY proxy.example.net:3128; DIRECT;`, using addresses reachable by both the PAC clients and the forward proxy.

In another terminal:

```sh
curl -fsS http://127.0.0.1:8080/health
curl -fsS 'http://127.0.0.1:8080/proxy.pac?minify=true' -o proxy.pac
curl --noproxy '' --proxy http://127.0.0.1:8888 https://example.com/
```

For a containerized run, export the same two required variables in your shell and publish both ports on loopback:

```sh
docker build -t dynamic-pac .
docker run --rm \
  -e REMOTE_PAC_URL -e PAC_PROXY \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8888:8888 \
  dynamic-pac
```

## PAC sources and endpoints

| PAC URL | Routing |
| --- | --- |
| `/proxy.pac` or `?source=remote` | Serves a GFWList-style PAC from `REMOTE_PAC_URL`, with the configured proxy chain injected. |
| `/proxy.pac?source=flora` | Uses APNIC China IPv4 ranges. Matching addresses go direct; other resolved addresses use the proxy unless covered by a local bypass. |
| `/proxy.pac?source=whitelist` | Uses [dnsmasq-china-list](https://github.com/felixonmars/dnsmasq-china-list). Listed domains and their subdomains, `.cn` domains, and local hosts go direct; other destinations use the proxy. |

Any source accepts `minify=true`. Flora also accepts `hash_base` (default `3011`, range `1001`–`99999`) and `mask_step` (default `2`, range `1`–`8`).

Use a trusted upstream PAC that implements `FindProxyForURL` and uses a `var proxy = '...';` declaration. GFWList mode on the forward proxy also expects the upstream PAC's JSON `var rules` array followed by `var lastRule`, as in [`demo.pac`](demo.pac).

| Endpoint | Response |
| --- | --- |
| `/health` | PAC source readiness as JSON. Returns `503` until the remote/GFWList cache is populated; `200` does not guarantee the other sources or the forward proxy are ready. |
| `/rules.json` | Extracted GFWList rules by default, direct domains with `?source=whitelist`, or source metadata (not IP ranges) with `?source=flora`. |
| `/debug/proxy` | Forward proxy diagnostics: rule counts, upstream addresses, and sample routes. |

Providers populate their caches in the background, trying Redis (if configured), the upstream source, then the bundled fallback file. A PAC source can return `503` until its data is ready. The forward proxy starts listening once its selected rules load.

## Configuration

Set environment variables before starting the process:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PAC_PROXY` | **Required** | PAC proxy chain and source of forward-proxy upstreams. Don't put credentials here: the chain is served to clients. |
| `REMOTE_PAC_URL` | **Required** | URL of the upstream GFWList-style PAC. |
| `LISTEN_HOST`, `LISTEN_PORT` | `0.0.0.0`, `8080` | PAC HTTP server bind address and port when started with `python app.py`. |
| `PROXY_PORT` | `8888` | Separate forward-proxy port. |
| `PROXY_MODE` | `gfwlist` | `gfwlist`: proxy blocklisted domains and go direct for unknown domains. `whitelist`: go direct for known Chinese domains and proxy unknown domains. Local bypasses apply in both modes. |
| `PROXY_STARTUP_TIMEOUT` | `10` | Seconds the PAC server waits for the forward proxy before starting without it. |
| `FETCH_PROXY` | Unset | Optional HTTP or SOCKS proxy URL for fetching the remote PAC and the domain whitelist. |
| `REDIS_URL` | Unset | Optional shared cache for all three sources. |
| `GFWLIST_CACHE_TTL`, `FLORA_CACHE_TTL`, `WHITELIST_CACHE_TTL` | `86400`, `604800`, `172800` | Cache lifetimes in seconds. |
| `FALLBACK_PAC_PATH`, `FLORA_FALLBACK_PATH`, `WHITELIST_FALLBACK_PATH` | `fallback.pac`, `fallback_ip_cn.json`, `fallback_domains.json` | Local fallback files. Flora and whitelist can update theirs after a successful fetch. |
| `PAC_PROXY_TS_ALT` | Unset | Alternate PAC proxy chain for clients on a Tailscale tailnet. Does not change the forward proxy's upstreams. |
| `TS_CLIENT_CIDRS` | `100.64.0.0/10` | Tailnet IPv4 ranges, as a comma-separated string or JSON array. |
| `TS_PASSTHROUGH_ENABLED` | Unset | Set to `1` to send `ts.net` and its subdomains direct in the generated Flora and whitelist PACs and in the forward proxy. Setting an alternate chain or explicit tailnet ranges also enables this behavior. |

The forward proxy prefers SOCKS5 upstreams over HTTP and can fail over among upstreams of the selected type. If no upstream is configured, it connects directly. A trailing `DIRECT` is a fallback for PAC clients, not for the forward proxy when its configured upstreams fail.

## Development

With the Python dependencies installed:

```sh
python -m pip install ruff
ruff check .
ruff format --check .
REMOTE_PAC_URL=http://unused.invalid/proxy.pac PAC_PROXY='DIRECT;' \
  python -m unittest discover -v -p 'test_*.py'
```
