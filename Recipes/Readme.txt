These folders contain snippets for log files for both Linux and Windows. For Windows only, also event viewer entries that can be added.

These recipes can grow to large numbers of files without bloating the default configuration.

Windows/Integrations contains scripts for ProcessToRunOnBan / ProcessToRunOnUnban, e.g. Cloudflare blocking and ban/unban alerts by e-mail or webhook: https://github.com/DigitalRuby/IPBan/blob/master/Recipes/Windows/Integrations/EmailAlert.ps1

Remote control software:
- ScreenConnect (ConnectWise Control): Windows/Integrations/ScreenConnect.ps1
- MeshCentral, Guacamole, NoMachine, SimpleHelp, BeyondTrust, RealVNC, RustDesk API server: Universal
- UltraVNC: Windows/LogFile. RDP and TightVNC on Windows are in the default config.
- xrdp, TigerVNC, TightVNC, TurboVNC, Tactical RMM: Linux/LogFile
- TeamViewer, AnyDesk and Splashtop connect through servers of the vendor, so there are no recipes for those. Limit access in the settings of the program.
