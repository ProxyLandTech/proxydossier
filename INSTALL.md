# Installing ProxyDossier

Find installers and corresponding checksum files in [GitHub Releases](https://github.com/ProxyLandTech/proxydossier/releases).

## Windows 10 or later (x64)

1. Download the NSIS setup executable and its matching .sha256 file.
2. Open PowerShell in your download folder and run:

   ~~~powershell
   Get-FileHash -Algorithm SHA256 .\ProxyDossier_0.1.0_x64-setup.exe
   ~~~

   Compare the displayed hash with the contents of the matching checksum file.
3. Run the setup executable and follow the prompts. Windows may display a SmartScreen warning because the installer is unsigned. After checking the download source and checksum, select **More info → Run anyway** if you choose to proceed.
4. Open ProxyDossier from the Start menu.

The installer includes the desktop app, command-line tool and offline WebView2 runtime.

## Linux (x64)

When an AppImage is published, download it and its matching checksum file. Verify with sha256sum -c NAME.AppImage.sha256, make it executable with chmod +x NAME.AppImage, and run the AppImage.

## macOS (Apple Silicon and Intel)

When a DMG is published, choose the build for your processor, verify with shasum -a 256 -c NAME.dmg.sha256, open the disk image and drag ProxyDossier to Applications. The macOS builds use ad-hoc signing. If Gatekeeper blocks a verified download, use **System Settings → Privacy & Security → Open Anyway** if you choose to proceed.
