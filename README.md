# AllDrop

Send files between any devices on the same network: Windows, macOS, Linux, iPhone, Android.

Run one small program on one computer. Every other device joins with its web browser, so there is nothing to install on it. No account, no internet connection, no cloud.

## Use it

1. Start AllDrop on a computer. Its page opens in your browser.
2. On another device, scan the QR code, or open the link and enter the code. The browser warns once about the certificate; [see why](#security), then continue to the page.
3. Choose a device, pick files, and accept them on the other side.

Any device can send to any other. If you start AllDrop on a second computer, it finds the first one; enter the code to join.

## Download

Get the file for your computer from the [latest release](https://github.com/Abtektas/alldrop/releases/latest).

**Windows:** run `alldrop-windows-x64.exe`. The file is not signed, so Windows may show a warning; choose *More info*, then *Run anyway*. Allow access on private networks when the firewall asks.

**macOS** (use `x64` instead of `arm64` on an Intel Mac):

```sh
curl -fLo alldrop https://github.com/Abtektas/alldrop/releases/latest/download/alldrop-macos-arm64
chmod +x alldrop && ./alldrop
```

**Linux** (`arm64` and `arm` are also available):

```sh
curl -fLo alldrop https://github.com/Abtektas/alldrop/releases/latest/download/alldrop-linux-x64
chmod +x alldrop && ./alldrop
```

Requires Windows 10, macOS 13 or Linux kernel 3.2, or newer.

## Options

| Option | Meaning |
|---|---|
| `-port 3737` | TCP and UDP port to use |
| `-host` | Host here even if AllDrop already runs on the network |
| `-http` | Do not encrypt. Only for devices that refuse the certificate |
| `-no-open` | Do not open the browser |
| `-version` | Print the version |

## Security

- **Encrypted on the network.** Devices use HTTPS (TLS 1.2 or newer). Plain HTTP connections from other devices are redirected to it.
- **Join code.** A device needs the six-character code to see others or send anything. The code is new each time AllDrop starts, and guessing is limited to 10 tries per minute and address.
- **You accept every transfer.** Nothing is saved until you choose *Save*.
- **Nothing is stored on the host.** Files stream through its memory.
- **Other websites are locked out.** AllDrop refuses requests that come from other sites open in your browser.

**Why does the browser warn?** Public certificates are not available for home network addresses, so AllDrop makes its own, and your browser cannot know it. The warning is expected the first time. To be sure you reached your own computer, compare the certificate's SHA-256 fingerprint in the browser with the one AllDrop prints. Skipping that check still protects you from people who only listen, but not from someone who actively pretends to be the host.

**Limits.** The host computer passes the files on, so it could read them: join only a host you trust. AllDrop does not scan files for malware. The certificate and its private key are kept in `alldrop/identity.pem` in your user configuration folder; delete it to get a new one.

Found a security problem? Please report it privately with *Report a vulnerability* on the repository's **Security** tab.

## If a device cannot connect

- Check that both devices use the same network. Guest Wi-Fi often blocks devices from reaching each other.
- Allow port 3737 (TCP and UDP) in the host computer's firewall.
- Turn off any VPN on both devices.
- Keep the AllDrop page open on both devices during a transfer.

## Build

You need [Go](https://go.dev/dl/) 1.22 or newer. There are no other dependencies.

```sh
go build        # for this computer
./build.sh      # for every platform, into dist/
```

## License

MIT
