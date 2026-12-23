# AllDrop

Send files between computers on the same network: Linux to Windows, Windows to macOS, macOS to Linux. Like AirDrop, for every system.

One small program per computer. No installation, no account, no internet connection, no cloud. Phones and tablets can join too, with only a web browser.

## Use it

1. Start AllDrop on each computer. Its page opens in your browser, and the computers find each other.
2. The first time, enter the code shown on one computer into the other. After that they connect by themselves.
3. Choose a computer, pick files or drop them on it, and choose *Save* on the other side.

Keep the AllDrop page open on both computers while you send. It does not matter which computer starts first or stops: the others stay connected.

**Phones and tablets:** scan the QR code on the page. The phone's browser warns once about the certificate; [see why](#security), then continue.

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
| `-port 3737` | TCP and UDP port; use the same on every computer |
| `-http` | Serve phones without encryption. Only for those that refuse the certificate |
| `-no-open` | Do not open the browser |
| `-version` | Print the version |

## Security

- **Encrypted on the network.** Traffic between devices uses TLS 1.2 or newer.
- **Computers recognize each other.** The first connection needs the six-character code. Then both computers check each other's keys every time, so nobody in between can read or change the files. No certificate warning appears between computers.
- **Codes are hard to guess.** They change each time AllDrop starts, and each address gets 10 tries per minute.
- **You accept every transfer.** Nothing is saved until you choose *Save*.
- **Other websites are locked out.** AllDrop refuses requests that come from other sites open in your browser.

**Why does a phone's browser warn?** Public certificates are not available for home network addresses, so AllDrop makes its own, and the browser cannot know it. To be sure you reached your own computer, compare the certificate's SHA-256 fingerprint in the browser with the one AllDrop prints. Skipping that check still protects you from people who only listen, but not from someone who actively pretends to be your computer.

**Limits.** One computer connects the others, and files between two others stream through its memory. So connect only computers you trust. AllDrop does not scan files for malware.

**To make a computer forget the others,** delete the `alldrop` folder in its user configuration folder: `%AppData%` on Windows, `~/Library/Application Support` on macOS, `~/.config` on Linux. It holds this computer's private keys; do not share it. A computer that you no longer trust still knows the old keys, so in that case delete the folder on all of your computers.

Found a security problem? Please report it privately with *Report a vulnerability* on the repository's **Security** tab.

## If a computer does not appear

- Check that both use the same network. Guest Wi-Fi often blocks devices from reaching each other.
- Allow AllDrop, or port 3737 (TCP and UDP), in the firewall. On Windows, set the network to *private*.
- Turn off any VPN.
- Under *Add a computer*, open *It does not appear?* and enter the other computer's address.

## Build

You need [Go](https://go.dev/dl/) 1.24 or newer. There are no other dependencies.

```sh
go build        # for this computer
./build.sh      # for every platform, into dist/
```

## License

MIT
