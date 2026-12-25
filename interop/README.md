# Interoperability Tests

Runs complete WebAuthn ceremonies between this library and a real Chromium based browser, using
[go-rod](https://github.com/go-rod/rod) and the DevTools virtual authenticator.

These are run manually and are not part of CI. This directory is a separate module, so `go test ./...` in the
repository root does not include it. It always tests the library source in the parent directory.

## Automated

```shell
make interop
```

| Variable          | Purpose                                                                                  |
|-------------------|------------------------------------------------------------------------------------------|
| `INTEROP_BROWSER` | Path to the browser. Defaults to an installed one; a browser is never downloaded.         |
| `INTEROP_HEADED`  | Shows the browser window when set to any value.                                          |

## By Hand

```shell
make interop-rp
```

Then open <http://localhost:8080> in any browser to test with a real authenticator. Use `localhost` rather than
`127.0.0.1`, as an IP address is not a valid RP ID. Everything is held in memory and lost on exit.
