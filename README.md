# vaultwarden-push-proxy

> [!WARNING]
> **This code was written entirely by AI (Claude Fable 5.2), and I didn't even
> look at it.** Use at your own risk. I personally use it, though. Do with that
> info what you want :-D

Works around the duplicate "login request" notification on the phone after
approving a *Log in with device* request on a self-hosted Vaultwarden with push
enabled ([discussion](https://github.com/dani-garcia/vaultwarden/discussions/6755),
[Android issue](https://github.com/bitwarden/android/issues/6857)).

It needs no patched Vaultwarden and no patched app. Vaultwarden talks to this
proxy instead of Bitwarden's push relay; the proxy forwards everything except
the one push that causes the second notification.

## Why the duplicate happens

1. After you approve, the server sends an `AuthRequestResponse` push (type 16)
   to the user's devices and asks the relay to skip the approving device.
2. Bitwarden's relay registers devices as `<installationId>_<deviceId>` but
   builds the "skip" rule from the bare `<deviceId>`, so nothing is skipped.
3. The Android app shows the "approve login" notification for type 16 too.

## Setup

1. Create a secret: `openssl rand -hex 24`.
2. Add the `push-proxy` service, see [`compose.example.yml`](compose.example.yml).
   It builds directly from this repository, so no files are added next to your
   compose file. The example pins the build to a full commit hash
   (`c64bf1394331…`), so nobody can swap the code under you: you only get new
   code when you change the hash yourself. To build from a local copy, clone
   into a subfolder and use `build: ./vaultwarden-push-proxy`.
   Give the service a hostname with a valid certificate on your reverse proxy.
3. In the proxy, set `PUSH_RELAY_URI` to the relay you used so far.
4. In Vaultwarden, set `PUSH_RELAY_URI=https://<proxy-host>/<secret>`.
   Leave `PUSH_IDENTITY_URI` unchanged.
5. `docker compose up -d --build`, then approve a login. The proxy log shows
   `/push/send -> dropped (AuthRequestResponse)`.

Lines like `rejected: GET /` are internet scanners probing the public hostname.
They get an empty 404 and are harmless.

The proxy hostname must resolve to a public IP from inside the Vaultwarden
container: Vaultwarden refuses requests to private addresses by default.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PROXY_SECRET` | required | First path segment Vaultwarden must send. At least 24 characters of `A-Z a-z 0-9 - _`. |
| `PUSH_RELAY_URI` | `https://push.bitwarden.com` | The real relay. EU: `https://api.bitwarden.eu`. |
| `MODE` | `drop` | `drop`: swallow type 16 pushes. `prefix`: rewrite `identifier` instead, see below. |
| `INSTALLATION_ID` | | Your push installation id. Only for `MODE=prefix`. |
| `LISTEN` | `0.0.0.0:8080` | Listen address (plain HTTP, TLS is the reverse proxy's job). |

`MODE=prefix` forwards every push but rewrites `identifier` to
`<INSTALLATION_ID>_<identifier>`, so the relay skips the acting device again.
It is the more correct fix, but it rests on reading the relay's source and has
not been confirmed against the real relay.

## Security notes

- The proxy stores no Bitwarden credentials. It passes Vaultwarden's bearer
  token through and does not log it. Push payloads contain ids, no vault data.
- Requests without the secret, with another method or to another path get an
  empty 404. Only `/push/register`, `/push/delete` and `/push/send` are served.
- The secret is part of Vaultwarden's `PUSH_RELAY_URI`, which the admin page and
  the support string show unmasked. Redact it before posting a support string.
  It also appears in your reverse proxy's access log, if enabled.
- Dropping type 16 does not affect the Android app as the *requesting* device:
  there the push only raises the same misleading notification.

## Status

A stopgap until the relay or the app is fixed upstream. Tested against a mock
relay only; see the warning at the top.

## License

[MIT](LICENSE)
