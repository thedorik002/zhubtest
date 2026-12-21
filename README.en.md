[Русский](README.md) · **English**

# ZapretHub 1.0

ZapretHub (ZHub) runs Zapret 2 and a VPN on Windows and Arch Linux. Choose a route for each app, then start either service or both with one click.

**Download  [Windows x64](https://github.com/othoryel/zhub/releases/download/v1.0/ZHub-1.0-Setup-x64.exe) · [Arch Linux](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-arch-linux.sh)**

[Windows Portable (ZIP)](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-windows-x64-portable.zip) · [SHA-256](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt) · [1.0 source](https://github.com/othoryel/zhub/releases/download/v1.0/zhub-1.0-source.zip)

![ZHub routes Firefox through the VPN, Discord through Zapret and Steam directly.](docs/zhub-banner.en.svg)

[Install](#install) · [First connection](#first-connection) · [Troubleshooting](#troubleshooting) · [Build](docs/build.en.md) · [Changelog](CHANGELOG.md)

## Install

**Already on 1.0?** Download the updated build manually to import VPN subscriptions up to 16 MiB. The version number is still 1.0.

**Windows 10/11 x64.** The installer is unsigned. [Verify its hash](#sha256) before running it.

- **Installer (EXE)** adds ZHub to the Start menu and downloads WebView2 from Microsoft if needed. The optional desktop shortcut restores ZHub from the tray.
- **Portable ZIP** runs without installation. Extract the entire archive and open `zhub.exe`.

Run ZHub as administrator to start Zapret or the VPN.

**Arch Linux x86_64.** Open a terminal in your downloads folder and run the script as your regular user.

```bash
bash zhub-1.0-arch-linux.sh
```

The installer builds ZHub locally and asks for `sudo` to install dependencies and set up the service. Run `zhub` to open the app. Updating restarts the service and may briefly interrupt your connection.

<a id="sha256"></a>
<details>
<summary>Verify a download with SHA-256</summary>

Compare the hash of your download with the entry for that filename in [SHA256SUMS.txt](https://github.com/othoryel/zhub/releases/download/v1.0/SHA256SUMS.txt). If they differ, don't run the file.

**Windows PowerShell**

```powershell
Get-FileHash .\ZHub-1.0-Setup-x64.exe -Algorithm SHA256
```

**Arch Linux**

```bash
sha256sum zhub-1.0-arch-linux.sh
```

</details>

## First connection

Zapret applies your selected strategy to matching connections. ZHub uses sing-box to route individual apps through a VPN. Choose **Direct** to bypass both.

1. To use Zapret, install **Zapret 2** in **Settings**. On **Home**, start a **Quick scan**. It tries up to 10 strategies on your network. Choose **Full scan** to test all available strategies.
2. To route individual apps through a VPN, install **sing-box** under **VPN components**. Open **VPN** and import your own profile or subscription. ZHub doesn't supply VPN servers.
3. In **Apps**, set **Zapret** as the default route, choose **VPN** for Firefox and **Direct** for Steam. Discord will use the default.
4. On **Home**, select Zapret 2, VPN or both. Choose a server if you're using a VPN, then press the power button. If you're already connected when you edit a rule, select **Apply and reconnect**.

> [!IMPORTANT]
> Zapret alone doesn't hide your IP address. If you leave only Zapret enabled, apps assigned to the VPN will also use Zapret outside the VPN tunnel. ZHub has no kill switch to block traffic if the tunnel drops.

<details>
<summary>See the dashboard and app rules</summary>

The dashboard shows session time and total tunnel traffic. These screenshots use demo data.

![ZHub dashboard with Zapret and VPN active, showing session time and traffic](docs/screenshots/overview-en.png)

![Two exceptions to the default Zapret route on the Apps screen](docs/screenshots/routing-en.png)

</details>

## Troubleshooting

| Problem | What to check |
| --- | --- |
| A site won't load | Open **Services** to check DNS, TCP and TLS. HTTP 404 means the server replied. ZHub checks separately for known ISP block pages. |
| You want to compare servers | Open the VPN list and click **Ping** next to a subscription. ZHub measures TCP connection time without changing servers. |
| An app uses the wrong route | In **Apps**, check the executable path. A full path takes precedence over a process name. App routing requires sing-box. OpenVPN and AmneziaWG use their own profile routes. |
| Discord voice or a FACEIT match won't connect | Open **Fixes** and try the preset for that issue. |

<details>
<summary>Connect Telegram on your computer and phone</summary>

Start TG WS Proxy on the **Telegram** page and click **Open in Telegram**. To use a phone on the same trusted network, choose **PC + phone on Wi-Fi**. Open the phone link in Telegram and leave the computer on. Keep the link private. It contains the proxy secret.

On iPhone, open the `https://t.me/proxy?...` link in Telegram and confirm the connection. Allow Telegram to access the local network in iOS Settings. For manual setup, choose MTProto and enter the PC’s LAN IPv4 address, port and full secret including `dd`. Do not use `127.0.0.1` or the tunnel address `172.29.209.1`.

</details>

<details>
<summary>Back up your profiles and rules before updating</summary>

Open **Settings → Backup → Create**, choose a password and download the `.zhub` file. You'll need both the file and the password to restore it. Restoring replaces your current settings and rules.

The earlier Python app used a different version sequence. If you're running 2.0, [download ZHub 1.0 manually](https://github.com/othoryel/zhub/releases/tag/v1.0).

</details>

[Report a bug](https://github.com/othoryel/zhub/issues/new/choose) · [Release 1.0](https://github.com/othoryel/zhub/releases/tag/v1.0) · [Third-party notices](THIRD_PARTY_NOTICES.md)
