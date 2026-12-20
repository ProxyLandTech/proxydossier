# ProxyDossier

ProxyDossier is an encrypted desktop application for creating and organising dossiers about people, their relationships, and supporting information. Store contact details, research notes, sources and documents in private vaults on your own computer.

No account, subscription or internet connection is required to use the application.

## Download & install on Windows

**[Download ProxyDossier for Windows (.exe)](https://github.com/ProxyLandTech/proxydossier/releases/download/v0.1.0/ProxyDossier_0.1.0_x64-setup.exe)**

[SHA-256 checksum](https://github.com/ProxyLandTech/proxydossier/releases/download/v0.1.0/ProxyDossier_0.1.0_x64-setup.exe.sha256) · [All releases](https://github.com/ProxyLandTech/proxydossier/releases)

**System requirements:** Windows 10 or Windows 11, 64-bit (x64).

1. Download the Windows NSIS installer (approximately 310 MB) and its checksum using the links above.
2. Verify the download using the [checksum instructions](INSTALL.md#windows-10-or-later-x64).
3. Double-click the installer and follow the installation prompts.
4. Open **ProxyDossier** from the Windows Start menu.

The Windows NSIS installer sets up everything required to run ProxyDossier, including the desktop application, the `pd` command-line tool and the offline Microsoft Edge WebView2 runtime.

> The Windows installer is unsigned, so Windows may display a SmartScreen warning. Once you have verified the file and its source, select **More info → Run anyway** if you choose to proceed.

## Getting started

1. Launch ProxyDossier and select **Create a new vault**. A vault is your encrypted collection of dossiers.
2. Give your vault a name, choose where to store it and enter a strong, memorable passphrase.
3. Keep **Create a recovery key** enabled. Save your recovery key somewhere secure and separate from your vault. It is shown only once.
4. Select your new vault, enter its passphrase and open it.
5. Click **New person**, add a name and any information you have, click **Review**, then **Add person** to save your first dossier.

Select a person to view or edit their profile. Use the sidebar to browse your dossiers, filter by tag or search for information. The vault menu at the bottom of the sidebar lets you switch vaults, share copies, make backups and lock your data.

## Features

| Feature | What you can do |
| --- | --- |
| **Multiple encrypted vaults** | Create and manage separate vaults for different collections. Switch between them using their individual passphrases. |
| **Person profiles** | Organise names, aliases, contact details, work information and other personal details. |
| **Search and organisation** | Search across dossiers, organise with tags and browse active, recently edited or archived records. |
| **Notes and custom fields** | Add and pin notes. Create your own fields and sections, including dates, dropdowns, links and references to other people. |
| **Sources and citations** | Record where information came from and see which facts each source supports. |
| **Encrypted file attachments** | Add documents and images by browsing or drag and drop. Preview supported files and save a copy when needed. Maximum 32 MiB per file. |
| **Relationship graph** | Visualise connections between people, organisations, places and accounts up to three steps away. Add and remove relationships directly from the graph. |
| **Change history** | See a history of confirmed changes to each dossier. |
| **Encrypted sharing** | Share a complete vault or a selected person's dossier using a separate transfer passphrase. |
| **Merge and compare** | Review incoming dossiers alongside your own data, accept or skip people, and choose which values to keep when information differs. |
| **Import and export** | Exchange structured TOML and JSON files through a reviewed import process. Export a person's dossier as an encrypted copy or plaintext data. |
| **Backups and recovery** | Back up your encrypted vault, including attachments, and use your recovery key if you forget its passphrase. |
| **Desktop and CLI** | Use the graphical application or the included `pd` command-line tool. Light and dark themes are available. |

## Sharing a vault or dossier

- To share your vault, open the vault menu and choose **Share a copy…**.
- To share an individual dossier, open the person's profile, select **Export**, then **Encrypted vault copy**.
- Save the `.pdvault` file and provide the recipient with its transfer passphrase through a separate secure channel.
- To bring a received copy into your vault, choose **Merge a vault copy…** from the vault menu. Review the differences and confirm only the changes you want to keep.

Each owner controls their own vault. Copies can be exchanged and merged manually, with a review before any changes are saved. Make a backup before merging.

## Privacy and data protection

- All vault data is stored locally. The application operates offline.
- Vault databases use SQLCipher encryption. File attachments are encrypted individually.
- Protect your passphrase and recovery key. If you lose both, your vault cannot be recovered.
- Back up regularly through **Back up this vault…** in the vault menu.
- Plaintext exports and files saved outside a vault can be read by anyone with access to those files. Keep them secure.
- Lock your vault when you step away from the computer.

## Keyboard shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl + K` | Search and command palette |
| `Ctrl + N` | New person |
| `Ctrl + Shift + N` | New note |
| `Ctrl + L` | Lock vault |

## Help and further information

- [Installer and checksum instructions](INSTALL.md)
- [Report a bug or request a feature](https://github.com/ProxyLandTech/proxydossier/issues)
- [Security reporting](SECURITY.md)

---

Developed by [ProxyLandTech](https://github.com/ProxyLandTech).
