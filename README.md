# AllDrop

Send files between computers on the same network: Linux to Windows, Windows to macOS, macOS to Linux. Like AirDrop, for every system.

One small program per computer. No installation needed, no account, no cloud, and no internet connection except to look for updates. Phones and tablets can join too, with only a web browser.

## Use it

1. Double-click AllDrop on each computer. Its page opens, and the computers find each other.
2. The first time, each page shows its own code. Type the code of one computer on the other; one direction is enough. After that they connect by themselves, and stay on the page as *Offline* while AllDrop is closed there. Click an offline computer to remove it from the list.
3. Click a computer and choose files, or drop them on it. Then choose *Save* on the other side.

**Received files** always go to the folder *AllDrop* in your documents. Under *Settings* you can take the desktop instead, or any other folder. AllDrop never replaces a file that is there already; the new one gets a number. If it cannot use the folder, for example because a disk is not connected, the browser saves the files among its downloads, and the page says so. Phones and guests always use their browser's downloads.

**Notifications:** when AllDrop's page is not in front, the system shows a notification if someone offers you a file, and when a transfer is done or fails. *Settings* can turn them off, or let the browser show them, so that a click on one opens the page. On Linux this needs `notify-send`, and choosing another folder needs `zenity` or `kdialog`.

*History* shows what was sent and received, with whom and when. It holds the last 200 transfers, stays in this browser and can be cleared.

**Faster: send with a right click.** Choose *Settings*, then *Send with a right click* on AllDrop's page once. After that:

| System | To send files |
|---|---|
| Windows | Drop them on the AllDrop icon on the desktop. Or right-click them and choose *Send with AllDrop*; on Windows 11 it is under *Show more options* |
| macOS, with the Mac app | Right-click them in the Finder and choose *Send with AllDrop*, under *Quick Actions* or *Services* |
| Linux | The same in the file managers of GNOME (under *Scripts*) and KDE |

AllDrop starts if necessary and shows the files; click the device that should get them. AllDrop must be open on the other computer too, or wait there in the background (below).

**One icon per person, on Windows:** *Desktop icon for …* on the page makes an icon that sends the files dropped on it straight to that computer. It finds the computer by its name, so make a new icon if the name changes.

**Always ready to receive:** under *Settings*, choose *Start with the computer*. AllDrop then waits in the background after you sign in, and its page opens by itself when someone offers you a file. Nothing is saved until you choose *Save*. While it waits, other people on the same network can see that AllDrop runs, so think twice on a laptop that you use in public places. *Close AllDrop* stops it until the next start.

The shortcuts start a copy of AllDrop in your user folder, so you can delete the download. The firewall or macOS may ask its questions once more for this copy. *Remove shortcuts* under *Settings* takes them away again; on a Mac, the copy in your *Applications* folder may stay.

Keep the AllDrop page open on both computers while you send, unless AllDrop waits in the background on the other one. To stop AllDrop, choose *Close AllDrop*; on Windows and with the Mac app it also stops two minutes after you close its page, unless it starts with the computer. The page is in English or Turkish. It does not matter which computer starts first or stops: the others stay connected.

**Phones, tablets and guests:** open *Phone or guest*. The first time, choose how phones connect: *easy*, without a warning and without encryption, or *encrypted*, where the phone's browser [warns once](#security). Then scan the QR code, or open the link and enter the guest code. This works until AllDrop stops.

## Download

Get the file for your computer from the [latest release](https://github.com/Abtektas/alldrop/releases/latest).

**Windows:** run `alldrop-windows-x64.exe`. The file is not signed, so Windows may show a warning; choose *More info*, then *Run anyway*. Allow access on private networks when the firewall asks.

**macOS:** download `AllDrop-mac.zip`, open it, and double-click *AllDrop*. The app is not signed by a registered developer, so macOS blocks it the first time. Open *System Settings > Privacy & Security*, scroll down and choose *Open Anyway*.

Or in a terminal, without that question (use `x64` instead of `arm64` on an Intel Mac):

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

## Update

When AllDrop's page opens, it asks GitHub whether there is a newer version, and shows *Update now* if there is one. One click downloads it, replaces the old version and opens AllDrop again; settings and known computers stay. *Check for updates* under *Settings* does the same at any time. After an update, macOS may ask its question about the local network once more.

Versions up to v0.9.0 have no such button. Download the new version once and open it: it closes the old one and takes its place, also for the shortcuts.

## Options

| Option | Meaning |
|---|---|
| `-port 3737` | TCP and UDP port; use the same on every computer |
| `-http` | Serve phones without encryption, like the *easy* choice on the page |
| `-no-open` | Do not open the browser; print the link to this computer's page instead |
| `-shortcuts en` | Add the icon and the right-click entry; `tr` for Turkish, `remove` to take them away |
| `-to NAME` | Send the files to the device with this name, as soon as it is connected |
| `-autostart on` | Start with the computer, in the background; `off` to stop that |
| `-background` | Start without opening the page |
| `-version` | Print the version |

Files after the options are shown on the page, ready to send: `alldrop photo.jpg`.

## Security

- **Encrypted on the network.** Traffic between devices uses TLS 1.2 or newer.
- **Your computers recognize each other.** Adding a computer needs a six-character code that works once and changes every few minutes. The code itself is never sent, and a computer that only pretends to be yours can test at most two guesses each time you enter it ([CPace](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/)). From then on both computers check each other's keys every time, so nobody in between can read or change the files. No certificate warning appears between computers.
- **Guests stay guests.** Phones and other people's computers use a separate guest code. It ends when AllDrop stops or when you switch phones to *encrypted*, and never makes a device trusted. Their names always end in *(guest)*, so a guest cannot pass for one of your computers.
- **Guessing is limited** to 10 wrong codes per minute and device, and 300 per minute in total.
- **You accept every transfer.** Nothing is saved until you choose *Save*. A sender cannot choose the folder or replace your files, and on Windows and macOS received files carry the same mark as downloads, so the system warns before it runs a program.
- **Updates are signed.** AllDrop installs only newer versions that carry its maker's signature. The key for it is not on GitHub, and the signed files are built outside GitHub. So taking over the GitHub account is not enough to send you a false update.
- **Local networks only.** AllDrop does not answer connections from the internet.
- **Other websites and other users of the computer are locked out.** Only the page that AllDrop opens can control it, and only until AllDrop stops.

**Why does a phone's browser warn?** Public certificates are not available for home network addresses, so AllDrop makes its own, and the browser cannot know it. To be sure you reached your own computer, compare the certificate's SHA-256 fingerprint in the browser with the one under *Check the warning* on AllDrop's page. Skipping that check still protects you from people who only listen, but not from someone who actively pretends to be your computer.

**What AllDrop does not protect against:**

- A trusted computer that turns bad. One of your computers connects the others, and files between two others stream through its memory. Adding a computer also lets it and the ones you added before reach each other. So add only computers that you own.
- Harmful files. AllDrop does not scan them.
- Someone on your network who wants to disturb. They can see that AllDrop runs and what your computer is called, and they could slow it down or block it.
- With the *easy* choice for phones, anyone on the network can read or change what phones and guests send and receive, and can join as a guest. Your computers stay encrypted among themselves. AllDrop remembers this choice on every network, so change it before you use AllDrop somewhere public. Switching to *encrypted* removes all phones and guests and makes a new guest code.

There has been no independent security audit; see [project status](#project-status).

**To make a computer forget the others,** delete the `alldrop` folder in its user configuration folder: `%AppData%` on Windows, `~/Library/Application Support` on macOS, `~/.config` on Linux. It holds this computer's private keys; do not share it. A computer that you no longer trust still knows the old keys, so in that case delete the folder on all of your computers.

Found a security problem? Please report it privately with *Report a vulnerability* on the repository's **Security** tab.

## Project status

As of v0.12.0, 25 December 2026. AllDrop works in every test so far, but it is young: **files have been sent between two real computers, a Windows computer and a Mac, only once so far, with v0.6.0.** Everything newer has only been tried on simulated computers and on GitHub's Windows and macOS computers.

**What it does:** finds computers, adds one with a code and reconnects without it, lets another computer take over when the host stops, sends in every direction, lets phones and guests join through the browser, encrypts, sends with a right click, waits in the background, keeps received files in one folder, shows notifications and a history, and updates itself with one click. The [releases](https://github.com/Abtektas/alldrop/releases) tell what each version added.

**Tested**

| What | How |
|---|---|
| Unit tests | On Windows, macOS and Linux for every change. On Linux also with the race detector, a short fuzz test of file names, and a check for known vulnerabilities in Go |
| Pairing, sending 30 MB files, guest, restart | v0.5.0 in Chromium, with two copies of AllDrop on one Linux computer |
| Three computers and a phone's browser, a firewall that blocks incoming connections, listening to the network traffic | v0.3.0, simulated on one Linux computer |
| The program starts and shows its page | v0.3.0 on a real Mac |
| A double click on the Windows program and the Mac app, without a terminal | On GitHub's Windows and macOS computers for every change |
| The page: pairing, 30 MB in both directions, a phone's browser with and without encryption, closing | v0.6.0, and again after its redesign, two simulated computers on Linux, in Chromium |
| Sending with a right click, new in v0.8.0 | The page with 30 MB, two simulated computers on Linux, in Chromium. On GitHub's Windows and macOS computers for every change: the menu entry starts AllDrop with the file |
| Sending files between a real Windows computer and a real Mac | v0.6.0, by the owner on 24 December 2026. The direction and the file sizes were not recorded |
| Memory and processor use while waiting in the background, v0.9.0 | Two computers simulated on Linux, 5 minutes: at most 15 MB and less than 0.05% of a processor. About 4 hours of searching for computers, sped up to 72 seconds: 16 to 17 MB, without growth. 40 transfers of 50 MB: at most 17 MB |
| Updating with one click, new in v0.10.0 | On Linux in Chromium, from the button to the new page. On GitHub's Windows and macOS computers for every change: a running AllDrop replaces itself, and refuses files that are changed, signed by someone else or older |
| The save folder, the history and added computers that stay, new in v0.11.0 | Two computers simulated on Linux, in Chromium: two files saved with the same content, a closed computer shown as *Offline*, and reconnecting without a code after either one restarts |
| Removing an offline computer, and opening the page from a typed address, new in v0.12.0 | On Linux in Chromium |

**Not tested yet**

- [ ] On real computers, everything newer than v0.6.0: the redesigned page (v0.7.0), the right click (v0.8.0), starting with the computer and icons per person (v0.9.0), updating with one click (v0.10.0), the warnings about failed transfers (v0.10.1), and the save folder and notifications (v0.11.0), above all folders that OneDrive or iCloud has moved
- [ ] The right click in the file managers of GNOME and KDE
- [ ] Sending to or from a real Linux computer, and between two real computers with the same system
- [ ] How the Windows program and the Mac app start on a real computer, with their questions about the network. The transfer above worked, but these steps were not recorded. On the one real Windows computer tried, v0.5.1 showed only its terminal window and no page. The cause is unknown; v0.6.0 starts in a different way, but it is not recorded whether its page opened there by itself
- [ ] A real iPhone, iPad or Android device, and any browser other than Chromium
- [ ] Very large files, slow or unstable Wi-Fi, and a computer that goes to sleep during a transfer

**Security reviews,** all with AI tools. Every hole that was found is fixed.

| Version | Review | Result |
|---|---|---|
| v0.2.0 to v0.5.0 | Each version. The largest scan, of v0.4.0, was incomplete: 20 of its 26 parts gave no result. A lighter review of all the code followed | The last three holes, which let someone on the network disturb AllDrop, were fixed in v0.5.1 |
| v0.6.0 | Only the changed code | Two minor holes, fixed in v0.7.0: a one-time link that other users of a Mac could see if the browser did not open, and a guest code that stayed valid after phones were switched from *easy* to *encrypted* |
| v0.7.0 to v0.10.0 | Only the changed code, among it the updates | A changed draft on GitHub could have been signed. Since then, the signed files are built on the maker's own computer |
| v0.11.0 | Only the code that saves received files and keeps added computers | No hole found |

There has been no independent audit by people, also not of AllDrop's own implementation of CPace, which only passes the test vectors of its draft.

**Known limits**

- An interrupted file starts again from the beginning.
- Folders cannot be sent; zip them first.
- Removing an offline computer from the page only tidies the list: it still knows the shared keys, and comes back when it connects again. See *To make a computer forget the others* above.
- The AllDrop page must stay open while files are sent. To receive, AllDrop must be open or wait in the background.
- Computers find each other over IPv4 only.
- The programs are not signed, so Windows and macOS may warn.
- On Windows and macOS, AllDrop does not check which user of the computer opens the link to its page. The link works once, for 10 minutes. Other users of the computer can also make AllDrop open its page on your screen, but they do not get it themselves.
- Someone on the network can still disturb it, for example with many fake computers that slow down the search.
- An update waits until files that pass through this computer have been sent. A very slow transfer can delay it; the new version is then used from the next start.

If you find a bug, please [open an issue](https://github.com/Abtektas/alldrop/issues).

### Roadmap

A proposed order, not a promise; there are no dates.

**Next: prove that it works on real devices**

- [ ] Try everything newer than v0.6.0 on real computers
- [ ] Send files to and from a real Linux computer
- [ ] Find out whether the page opens on the Windows computer where v0.5.1 showed only a terminal
- [ ] Try a real iPhone and a real Android phone, with both the *easy* and the *encrypted* choice
- [ ] Fix what these tests find

**Then: what is missing most when sending**

- [ ] Continue an interrupted file instead of starting again
- [ ] Send folders without zipping them first
- [ ] Test very large files, unstable Wi-Fi and sleeping computers

**Later, or not decided**

- [ ] Signed programs, so that Windows and macOS warn less. This needs paid developer accounts
- [ ] An independent security audit, above all of the pairing (CPace)
- [ ] Finding computers over IPv6

## If a computer does not appear

- Check that both use the same network. Guest Wi-Fi often blocks devices from reaching each other.
- Wait up to 20 seconds. If one computer's firewall blocks incoming connections, it finds the other one, not the reverse.
- If both firewalls block, allow AllDrop or port 3737 (TCP and UDP) on one of them. On Windows, set the network to *private*.
- Turn off any VPN.
- Under *Add a computer*, open *The other computer does not appear?* and enter the other computer's address and code.

## Build

You need [Go](https://go.dev/dl/) 1.25 or newer. There are no other dependencies.

```sh
go build        # for this computer
./build.sh      # for every platform, into dist/; the Mac app only on a Mac
```

To release a version, push its tag. GitHub tests it and makes a draft. Then check out the tag on the Mac that has the signing key and run `./sign.sh v1.2.3`. It builds the files again from that commit, signs them and publishes the release.

## License

MIT
