net_agent (Windows) install

1. Unzip this whole folder on the PC (do not run install.bat from inside the zip).
2. Double-click install.bat. Answer "Yes" to the administrator prompt.
3. A black window shows the steps. The task status in step 3 means it is registered,
   and the first report is sent right away. The PC appears on the monitor screen shortly.
   It then reports every 30 minutes (Task Scheduler: net_agent).

If the monitor server is not found automatically, create a file monitor.txt in this folder
with one line, the server IP (e.g. 192.0.2.10), and run install.bat again.

If something fails, the same text is saved in install.log in this folder.
Installed program: C:\ProgramData\net_agent\net_agent.exe
Update: replace net_agent.exe in this folder with the new one and run install.bat again.
        An older one that is running is stopped automatically.
The running version (commit ID) is shown on the monitor screen, in the checks of the PC.
