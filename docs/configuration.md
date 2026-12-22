# Configuring Rigging's control plane

Settings come from `appsettings.json`, environment variables (`Rigging__PublicUrl`, with two underscores for each
`:`) or the command line (`--Rigging:PublicUrl=...`). This page covers the web UI and sign-in.

| Setting | Default | What it does |
| --- | --- | --- |
| `Rigging:DataPath` | `/data` in the image | Where the database and the Data Protection keys live |
| `Rigging:PublicUrl` | not set | The address people and agents use, for example `https://rigging.example.com:8443`. Every absolute URL Rigging builds comes from it, port included |
| `Rigging:TrustedProxies` | none | Proxies whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed: addresses or CIDR ranges, comma-separated or as an array (`Rigging__TrustedProxies__0`). With none, the headers are ignored |
| `Rigging:FrameAncestors` | `'none'` | Origins that may show Rigging in a frame, space-separated, for example `https://homeport.example.com` |

## The public URL must be the root of a host name

In v0 the web UI is served at `/`. `Rigging:PublicUrl` therefore can't have a path: `https://rigging.example.com:8443`
works, but `https://example.com/rigging` stops Rigging at startup with a message saying so. Give Rigging its own host
name, or its own port, on your proxy.

## Behind a reverse proxy

If a proxy ends TLS in front of Rigging, put its address in `Rigging:TrustedProxies`. Otherwise every request looks
like plain HTTP from the proxy: sign-in limits see one address, and the session cookie can't be a `Secure`,
`__Host-` cookie. Rigging logs a warning at startup when `Rigging:PublicUrl` is https and no proxy is trusted.

## Admin accounts

Admins are created on the server, never in the browser. In the container:

```sh
docker exec -it rigging dotnet Rigging.Web.dll admin create josh       # asks for the password twice, without echoing it
docker exec rigging dotnet Rigging.Web.dll admin list
docker exec -it rigging dotnet Rigging.Web.dll admin reset-password josh
docker exec rigging dotnet Rigging.Web.dll admin reset-totp josh       # set up the authenticator again at next sign-in
docker exec rigging dotnet Rigging.Web.dll admin disable josh
docker exec rigging dotnet Rigging.Web.dll admin enable josh
```

Passwords are never accepted on the command line. Without a terminal (`-i` only), the first line of stdin is the
password, for scripts. Every admin signs in with a password and a code from an
authenticator app; the first sign-in sets the authenticator up with a QR code. Resetting the password or two-factor,
or disabling an admin, signs them out everywhere at once.

## Sign-in limits

Failed sign-ins are limited; successful ones don't count. A password may fail 5 times per address and user name, 50
times per address, and 200 times per user name from all addresses; a two-factor code may fail 6 times per user name.
An address is an IPv4 address or an IPv6 /64.

The windows are fixed, not sliding. Each one lasts 15 minutes from its first failure, and the count starts again when
it ends. So "5 per address and user name" means up to 5 failures per window that starts at the first failure: in the
worst case, about 10 in any 15 minutes (one at the start of a window, 4 more just before it ends and 5 just after). The other limits behave the same
way. When a user name has reached its limit, an address with no recent failures for it may still try once every 30
seconds, so the real admin can't be locked out.

## Showing Rigging inside HomePort

HomePort can show Rigging as a tab in a frame. For that:

- Put HomePort's origin in `Rigging:FrameAncestors`, for example `https://homeport.example.com`.
- Run both on the **same site**: for example `rigging.example.com` inside `homeport.example.com`. Rigging's session
  cookie is `SameSite=Strict`, so a browser only sends it into the frame when HomePort and Rigging share the
  registrable domain (`example.com`). On different sites the frame always looks signed out.
- Sign-in always happens at the top level, never inside the frame, so a password is only typed on Rigging's own page.
  When the frame lands on the sign-in page, it shows "Open Rigging in a new tab to sign in" instead. Sign in there,
  then reload the tab in HomePort.
