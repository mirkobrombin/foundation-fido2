# fido2

CTAP2 for Foundation programs on Linux: talk to a FIDO2 security key over hidraw, make a
credential with the `hmac-secret` extension and get a 32-byte secret from it, the building block
for unlocking a disk or a key file with a security key.

| Area | Names |
| --- | --- |
| Devices | `Devices` lists the hidraw nodes whose report descriptor has the FIDO usage page |
| Transport | `Transport` contract; `HID`, opened with `OpenHID` or `OpenHIDDescriptor`, speaks CTAPHID with 64-byte reports, skips keepalives and cancels a request after `Timeout` milliseconds (30 s) |
| Client | `NewClient`; `Info`, `Register`, `Secret`, with PIN/UV auth protocols 1 and 2 |
| CBOR | `Encode*`, `NewMap`, `NewList` write CTAP2 canonical CBOR; `Decode` reads it into a `Message` |
| Testing | `Soft`, a security key made of software, made with `NewSoft` |

A credential is made with `"rk": false`, so it lives only as its ID on the caller's side. A key with
a PIN needs it for `Register`; `Secret` only needs a touch.

Failures come back as `Error`: the CTAP2 statuses a caller acts on have their own variant
(`PINRequired`, `PINInvalid`, `PINBlocked`, `Denied`, `NoCredential`, `Excluded`, `NoHmacSecret`),
`Timeout` when the key stays silent, and `Status` for any other status byte. `Describe` turns one
into words.

## Use

```
dependency fido2 ^0.1.0 registry foundation
```

```foundation
import fido2
import std.bytes
import std.text
import texts

fn diskSecret(path String, id String, salt bytes.Bytes) Result<own bytes.Bytes, fido2.Error> {
    const opened = fido2.OpenHID(path) else error {
        return .Err(error)
    }
    var device = opened
    var client = fido2.NewClient()
    var ids = texts.NewList()
    ids.Append(text.Copy(id))
    const found = client.Secret(&device, "example.org", ids, salt) else error {
        device.Close()
        return .Err(error)
    }
    device.Close()
    const output = found.Output.Copy() else {
        return .Err(.Malformed)
    }
    .Ok(output)
}
```

The client borrows the transport on every call, so one `Soft` or one `HID` can serve several
clients.

## Tests

```sh
foundationc package resolve .
foundationc test .
```

The tests drive the client against `Soft`. The build needs the development files of OpenSSL, for
the `crypto` package.

## License

MIT OR Apache-2.0.
