@echo off
REM ============================================================================
REM ReVPN.bat - native Windows wrapper for build-windows\ReVPN-engine.exe
REM
REM Same idea as the bash `ReVPN` script: with no arguments, show an
REM interactive menu; with flags, translate them straight to the engine's
REM --mode/--comm/--server arguments. No whiptail/curses here - plain
REM `set /p` prompts, since that's what a native .bat can do without any
REM extra tools, on any Windows box.
REM
REM Scope: --server, --client and --decentralized are supported.
REM --client and --decentralized need Wintun (wintun.dll from
REM https://www.wintun.net/, next to ReVPN-engine.exe - install.bat fetches
REM it for you) and Administrator; they load Wintun dynamically and refuse
REM with a clear message if the DLL is missing. There is no --stress here:
REM batch has no good way to
REM run a background server + N synthetic clients and read its output back;
REM use python\ReVPN.py --stress (or dist\ReVPN.exe --stress) for that.
REM
REM Firewall: on every real run (anything but --help), this script makes
REM sure a Windows Firewall rule allowing ReVPN-engine.exe's UDP traffic
REM exists - see ENSURE_FIREWALL below. If it's missing and we're not
REM Administrator, Windows pops the normal UAC "allow this app" prompt
REM (that's the one "ask" the user sees); once elevated, the rule is
REM added silently ("auto allowed") and this same command line re-runs.
REM Without it, Windows Firewall quietly drops unsolicited inbound UDP,
REM which breaks --server and makes --client/--decentralized punch
REM forever with RX stuck at 0.
REM ============================================================================
setlocal enabledelayedexpansion
REM Bump alongside REVPN_VERSION in engine/meshvpn.cpp so this wrapper
REM and the engine binary it calls always report the same version.
set "REVPN_VERSION=2.0.0"
set "SELF_DIR=%~dp0"
set "ENGINE=%SELF_DIR%build-windows\ReVPN-engine.exe"

if not exist "%ENGINE%" (
    echo ReVPN: engine not found at "%ENGINE%"
    echo        Build it first: build_windows.sh ^(from Linux/WSL, needs mingw-w64^)
    call :PAUSE_ON_ERROR 1
    exit /b 1
)

if /i "%~1"=="--help" goto SKIP_FIREWALL
if /i "%~1"=="--show-key" goto SKIP_FIREWALL
if /i "%~1"=="-h"     goto SKIP_FIREWALL
call :ENSURE_FIREWALL %*
if "%FW_RELAUNCHED%"=="1" exit /b 0
:SKIP_FIREWALL

set "PORT=9000"
set "PORT_SET=false"
set "WORKERS=4"
set "VPN_IP="
set "CONNECT="
set "SUBNET=16"
set "MTU=1340"
set "SERVER_KEY="
set "KEY_FILE=%SELF_DIR%config\identity.key"
set "AUTH_FILE=%SELF_DIR%config\authorized_keys"
if not exist "%SELF_DIR%config" mkdir "%SELF_DIR%config"
set "RELAY_ONLY=false"
set "MODE="
set "DC_ID="
set "PEER_TOKENS="
set "DC_SESSION="

if "%~1"=="" goto MENU

:PARSE
if "%~1"=="" goto AFTERPARSE
if /i "%~1"=="--server"       (set "MODE=server" & shift & goto PARSE)
if /i "%~1"=="--client"       (set "MODE=client" & shift & goto PARSE)
if /i "%~1"=="--decentralized" (set "MODE=decentralized" & shift & goto PARSE)
if /i "%~1"=="--help"       goto HELP
if /i "%~1"=="-h"           goto HELP
if /i "%~1"=="--port"       (set "PORT=%~2" & set "PORT_SET=true" & shift & shift & goto PARSE)
if /i "%~1"=="--workers"    (set "WORKERS=%~2"  & shift & shift & goto PARSE)
if /i "%~1"=="--connect"    (set "CONNECT=%~2"  & shift & shift & goto PARSE)
if /i "%~1"=="--vpn-ip"     (set "VPN_IP=%~2"   & shift & shift & goto PARSE)
if /i "%~1"=="--subnet"     (set "SUBNET=%~2"   & shift & shift & goto PARSE)
if /i "%~1"=="--mtu"        (set "MTU=%~2"      & shift & shift & goto PARSE)
if /i "%~1"=="--server-key" (set "SERVER_KEY=%~2" & shift & shift & goto PARSE)
if /i "%~1"=="--show-key"   goto SHOWKEY
if /i "%~1"=="--encrypt"    (
    if /i "%~2"=="false" (
        echo ReVPN: encryption can't be turned off any more
        call :PAUSE_ON_ERROR 1
        exit /b 1
    )
    shift & shift & goto PARSE
)
if /i "%~1"=="--relay-only" (set "RELAY_ONLY=true" & shift & goto PARSE)
if /i "%~1"=="--id"         (set "DC_ID=%~2"    & shift & shift & goto PARSE)
if /i "%~1"=="--peer-token" (set "PEER_TOKENS=!PEER_TOKENS! --peer-token %~2" & shift & shift & goto PARSE)
if /i "%~1"=="--session"    (set "DC_SESSION=%~2" & shift & shift & goto PARSE)
echo ReVPN: unknown option '%~1' ^(see: ReVPN.bat --help^)
call :PAUSE_ON_ERROR 1
exit /b 1

:AFTERPARSE
if "%MODE%"=="server" goto RUNSERVER
if "%MODE%"=="client" goto RUNCLIENT
if "%MODE%"=="decentralized" goto RUNDECENTRALIZED
echo ReVPN: one of --server, --client or --decentralized is required
goto HELP

REM ============================================================================
REM Interactive menu
REM ============================================================================
:MENU
cls
echo ReVPN v%REVPN_VERSION% - Main Menu - Creative By Rezier Labs
echo ==============================================================
echo   1^) Server         Start this machine as the relay/rendezvous server
echo   2^) Client         Join a ReVPN server as a client
echo   3^) Decentralized  Connect directly to a peer - no server, just a token
echo   4^) Help           Show full --help text
echo   5^) Quit           Exit
echo.
set /p "CHOICE=Choose [1-5]: "
if "%CHOICE%"=="1" goto SERVERFORM
if "%CHOICE%"=="2" goto CLIENTFORM
if "%CHOICE%"=="3" goto DECENTRALIZEDFORM
if "%CHOICE%"=="4" goto HELP
if "%CHOICE%"=="5" exit /b 0
if "%CHOICE%"=="" exit /b 0
echo Unknown choice.
pause >nul
goto MENU

:SERVERFORM
echo.
echo -- Server Settings --
REM `set /p X=prompt` is NOT reliable about leaving X unchanged when you
REM just press Enter (Wine's cmd.exe blanks it; some real cmd.exe builds
REM keep it) - so every prompt reads into a _IN scratch var and only
REM overwrites the real one if you actually typed something.
set "PORT_IN="
set /p "PORT_IN=Port to listen on [%PORT%]: "
if not "%PORT_IN%"=="" set "PORT=%PORT_IN%"
set "WORKERS_IN="
set /p "WORKERS_IN=Worker threads [%WORKERS%]: "
if not "%WORKERS_IN%"=="" set "WORKERS=%WORKERS_IN%"
set /p "ASPEER=Also join the mesh yourself, so clients can reach this server at its own VPN IP? (y/N): "
if /i "%ASPEER%"=="y" (
    if "!VPN_IP!"=="" set "VPN_IP=10.13.0.1"
    set "VPN_IP_IN="
    set /p "VPN_IP_IN=This server's VPN IP [!VPN_IP!]: "
    if not "!VPN_IP_IN!"=="" set "VPN_IP=!VPN_IP_IN!"
    set "SUBNET_IN="
    set /p "SUBNET_IN=VPN network prefix length [!SUBNET!]: "
    if not "!SUBNET_IN!"=="" set "SUBNET=!SUBNET_IN!"
    set "MTU_IN="
    set /p "MTU_IN=TUN MTU, 576-9216 - 1340 is safe over the internet, 1500 for same-LAN, up to 9000 for jumbo frames if every hop supports them [!MTU!]: "
    if not "!MTU_IN!"=="" set "MTU=!MTU_IN!"
) else (
    set "VPN_IP="
)
echo.
echo Start Server:
echo   Port    : %PORT%
echo   Workers : %WORKERS%
if "%VPN_IP%"=="" (echo   VPN IP  : None ^(pure bridge^)) else (echo   VPN IP  : %VPN_IP%/%SUBNET%  ^(server joins as a peer, MTU %MTU%^))
set /p "CONFIRM=Proceed? (Y/n): "
if /i "%CONFIRM%"=="n" goto MENU
goto RUNSERVER

:CLIENTFORM
echo.
echo -- Client Settings --
set "CONNECT_IN="
set /p "CONNECT_IN=Address of the server to join, ip:port [%CONNECT%]: "
if not "%CONNECT_IN%"=="" set "CONNECT=%CONNECT_IN%"
if "%VPN_IP%"=="" set "VPN_IP=10.13.0.2"
set "VPN_IP_IN="
set /p "VPN_IP_IN=This node's VPN IP [%VPN_IP%]: "
if not "%VPN_IP_IN%"=="" set "VPN_IP=%VPN_IP_IN%"
set "SUBNET_IN="
set /p "SUBNET_IN=VPN network prefix length [%SUBNET%]: "
if not "%SUBNET_IN%"=="" set "SUBNET=%SUBNET_IN%"
set "MTU_IN="
set /p "MTU_IN=TUN MTU, 576-9216 - 1340 is safe over the internet, 1500 for same-LAN, up to 9000 for jumbo frames if every hop supports them [%MTU%]: "
if not "%MTU_IN%"=="" set "MTU=%MTU_IN%"
set "SKEY_IN="
set /p "SKEY_IN=The server's public key [%SERVER_KEY%]: "
if defined SKEY_IN set "SERVER_KEY=!SKEY_IN!"
set /p "PUNCH=Try direct UDP hole punching first, auto relay fallback? (Y/n): "
if /i "%PUNCH%"=="n" (set "RELAY_ONLY=true") else (set "RELAY_ONLY=false")
if /i "%PORT_SET%"=="false" set "PORT=51820"
set /p "PORTMODE=Local UDP port - automatic (engine default 51820) or manual? (A/m): "
if /i "%PORTMODE%"=="m" (
    set "CPORT_IN="
    set /p "CPORT_IN=Local UDP port to bind/punch from [%PORT%]: "
    if not "%CPORT_IN%"=="" set "PORT=%CPORT_IN%"
    set "PORT_SET=true"
) else (
    set "PORT_SET=false"
)
echo.
echo Join as Client:
echo   Server  : %CONNECT%
echo   VPN IP  : %VPN_IP%/%SUBNET%
echo   MTU     : %MTU%
if /i "%PORT_SET%"=="true" (echo   Local port : %PORT%) else (echo   Local port : ^(engine default, 51820^))
if "%RELAY_ONLY%"=="true" (echo   Mode    : relay-only) else (echo   Mode    : p2p + auto relay fallback)
set /p "CONFIRM=Proceed? (Y/n): "
if /i "%CONFIRM%"=="n" goto MENU
goto RUNCLIENT

:DECENTRALIZEDFORM
echo.
echo -- Decentralized Settings (no server - direct token exchange) --
if "%DC_ID%"=="" set "DC_ID=me"
set "DCID_IN="
set /p "DCID_IN=Your display name, shown in the token [%DC_ID%]: "
if not "%DCID_IN%"=="" set "DC_ID=%DCID_IN%"
if "%VPN_IP%"=="" set "VPN_IP=10.13.0.2"
set "VPN_IP_IN="
set /p "VPN_IP_IN=This node's VPN IP [%VPN_IP%]: "
if not "%VPN_IP_IN%"=="" set "VPN_IP=%VPN_IP_IN%"
set "SUBNET_IN="
set /p "SUBNET_IN=VPN network prefix length [%SUBNET%]: "
if not "%SUBNET_IN%"=="" set "SUBNET=%SUBNET_IN%"
set "MTU_IN="
set /p "MTU_IN=TUN MTU, 576-9216 - 1340 is safe over the internet, 1500 for same-LAN, up to 9000 for jumbo frames if every hop supports them [%MTU%]: "
if not "%MTU_IN%"=="" set "MTU=%MTU_IN%"
if /i "%PORT_SET%"=="false" set "PORT=51001"
set /p "PORTMODE=Local UDP port - automatic (engine default 51001) or manual? (A/m): "
if /i "%PORTMODE%"=="m" (
    set "DPORT_IN="
    set /p "DPORT_IN=Local UDP port to bind/punch from [%PORT%]: "
    if not "%DPORT_IN%"=="" set "PORT=%DPORT_IN%"
    set "PORT_SET=true"
) else (
    set "PORT_SET=false"
)
set "DC_SESSION="
set /p "SESS=Save a session file so a crash/restart reconnects without re-pasting tokens? (y/N): "
if /i "%SESS%"=="y" (
    set "SESS_IN="
    set /p "SESS_IN=Session file path [%SELF_DIR%config\session-%DC_ID%.token]: "
    if "%SESS_IN%"=="" (set "DC_SESSION=%SELF_DIR%config\session-%DC_ID%.token") else (set "DC_SESSION=%SESS_IN%")
)
echo.
echo Connect directly to a peer - no server:
echo   Your name : %DC_ID%
echo   VPN IP    : %VPN_IP%/%SUBNET%
echo   MTU       : %MTU%
if /i "%PORT_SET%"=="true" (echo   Local port : %PORT%) else (echo   Local port : ^(engine default, 51001^))
if not "%DC_SESSION%"=="" (echo   Session : %DC_SESSION%) else (echo   Session : off ^(always re-paste tokens^))
echo.
echo Next: this will print a short token - send that to every peer you want
echo in the mesh (chat, voice, ...) - then ask you to paste each peer's token
echo back, one per line (blank line to finish).
set /p "CONFIRM=Proceed? (Y/n): "
if /i "%CONFIRM%"=="n" goto MENU
goto RUNDECENTRALIZED

REM ============================================================================
REM Launchers
REM ============================================================================
:SHOWKEY
"%ENGINE%" --mode pubkey --key-file "%KEY_FILE%"
exit /b %ERRORLEVEL%

:RUNSERVER
set "SELFPEER="
if not "%VPN_IP%"=="" set "SELFPEER=--vpn-ip %VPN_IP% --subnet %SUBNET% --mtu %MTU%"
if "%VPN_IP%"=="" (
    echo ReVPN: starting server on 0.0.0.0:%PORT% ^(%WORKERS% workers^)
) else (
    echo ReVPN: starting server on 0.0.0.0:%PORT% ^(%WORKERS% workers^), joining mesh as %VPN_IP%/%SUBNET%
)
"%ENGINE%" --mode server --bind 0.0.0.0:%PORT% --workers %WORKERS% --key-file "%KEY_FILE%" --authorized "%AUTH_FILE%" %SELFPEER%
set "RC=%ERRORLEVEL%"
call :PAUSE_ON_ERROR %RC%
exit /b %RC%

:RUNCLIENT
if not defined VPN_IP (
    echo ReVPN: --client requires --vpn-ip ^<ip^>
    call :PAUSE_ON_ERROR 1
    exit /b 1
)
if not defined CONNECT (
    echo ReVPN: --client requires --connect ^<ip:port^>
    call :PAUSE_ON_ERROR 1
    exit /b 1
)
if not defined SERVER_KEY (
    echo ReVPN: --client requires --server-key ^<the server's public key^>
    echo        This device's own key, to be added on the server, is:
    "%ENGINE%" --mode pubkey --key-file "%KEY_FILE%"
    call :PAUSE_ON_ERROR 1
    exit /b 1
)
REM cmd.exe treats "=" as a separator and eats the one every key ends with
if not "!SERVER_KEY:~-1!"=="=" set "SERVER_KEY=!SERVER_KEY!="
set "COMM=p2p"
if /i "%RELAY_ONLY%"=="true" set "COMM=relay"
set "PORTFLAG="
if /i "%PORT_SET%"=="true" set "PORTFLAG=--port %PORT%"
echo ReVPN: joining %CONNECT% as %VPN_IP%/%SUBNET%  (mode=%COMM%)
if /i "%COMM%"=="p2p" echo ReVPN: will try direct UDP hole punching, auto-relay on failure
"%ENGINE%" --mode client --key-file "%KEY_FILE%" --server-key "!SERVER_KEY!" --vpn-ip %VPN_IP% --server %CONNECT% --comm %COMM% --subnet %SUBNET% --mtu %MTU% %PORTFLAG%
set "RC=%ERRORLEVEL%"
call :PAUSE_ON_ERROR %RC%
exit /b %RC%

:RUNDECENTRALIZED
if not defined DC_ID (
    echo ReVPN: --decentralized requires --id ^<name^>
    call :PAUSE_ON_ERROR 1
    exit /b 1
)
if not defined VPN_IP (
    echo ReVPN: --decentralized requires --vpn-ip ^<ip^>
    call :PAUSE_ON_ERROR 1
    exit /b 1
)
set "PORTFLAG="
if /i "%PORT_SET%"=="true" set "PORTFLAG=--port %PORT%"
set "SESSFLAG="
if not "%DC_SESSION%"=="" (
    set "SESSFLAG=--session %DC_SESSION%"
    echo ReVPN: reconnect-on-restart enabled - session file: %DC_SESSION%
)
echo ReVPN: decentralized mode - no server, direct token exchange with your peer(s)
"%ENGINE%" --mode decentralized --key-file "%KEY_FILE%" --id %DC_ID% --vpn-ip %VPN_IP% --subnet %SUBNET% --mtu %MTU%!PEER_TOKENS! %PORTFLAG% %SESSFLAG%
set "RC=%ERRORLEVEL%"
call :PAUSE_ON_ERROR %RC%
exit /b %RC%

REM ============================================================================
REM Keeps the window open on a non-zero exit so a double-clicked ReVPN.bat
REM (no parent cmd.exe to return output to) doesn't vanish the instant the
REM engine crashes or refuses to start (missing Administrator, missing
REM wintun.dll, bad token, TUN setup failure, ...) - without this, the
REM window closes before anyone can read why. A clean exit (Ctrl+C, normal
REM shutdown) still closes immediately as before.
REM ============================================================================
:PAUSE_ON_ERROR
if "%~1"=="0" exit /b 0
echo.
echo ==============================================================
echo ReVPN exited with error code %~1 - see the output above for why.
echo ==============================================================
pause
exit /b 0

REM ============================================================================
:HELP
echo ReVPN.bat v%REVPN_VERSION% - native Windows wrapper for ReVPN-engine.exe
echo Creative By Rezier Labs
echo.
echo USAGE:
echo   ReVPN.bat                              Launch the interactive menu
echo   ReVPN.bat --server  [options]          Start this machine as the relay/rendezvous server
echo   ReVPN.bat --client  [options]          Join a ReVPN server as a client
echo   ReVPN.bat --decentralized [options]    Join a peer directly, no server - just a token
echo   ReVPN.bat --show-key                   Print this machine's public key
echo   ReVPN.bat --help, -h                   Show this help
echo.
echo   Every device has its own key. A server only admits devices listed in its
echo   config\authorized_keys, one per line: ^<public key^> ^<vpn ip^> [name]
echo   Never share config\identity.key. Traffic is always encrypted.
echo.
echo SERVER OPTIONS:
echo   --port ^<n^>          UDP port to listen on         (default: 9000)
echo   --workers ^<n^>       Server worker threads          (default: 4)
echo   --vpn-ip ^<ip^>       Also join the mesh as a peer, reachable
echo                       at this VPN IP (default: pure bridge, no TUN)
echo   --subnet ^<n^>        VPN network prefix length, with --vpn-ip (default: 16)
echo   --mtu ^<n^>           TUN MTU, with --vpn-ip, 576-9216        (default: 1340)
echo.
echo CLIENT OPTIONS:
echo   --connect ^<ip:port^>  Address of the ReVPN server to join    (required)
echo   --server-key ^<key^>   The server's public key                 (required)
echo   --vpn-ip ^<ip^>        This node's VPN IP, e.g. 10.13.0.2      (required)
echo   --subnet ^<n^>         VPN network prefix length              (default: 16)
echo   --mtu ^<n^>            TUN MTU, 576-9216 - 1340 is safe over the
echo                         internet, 1500 for same-LAN, up to 9000 for
echo                         jumbo frames IF every hop on the real path
echo                         supports them                    (default: 1340)
echo   --port ^<n^>           Local UDP port this client binds/punches
echo                         from - pick your own for a stable
echo                         firewall/port-forward rule across restarts
echo                         (default: 51820)
echo   --relay-only          Never attempt direct UDP hole punching
echo.
echo DECENTRALIZED OPTIONS:
echo   --id ^<name^>          Your display name in the token          (required)
echo   --vpn-ip ^<ip^>        This node's VPN IP, e.g. 10.13.0.2       (required)
echo   --subnet ^<n^>         VPN network prefix length               (default: 16)
echo   --mtu ^<n^>            TUN MTU, 576-9216                       (default: 1340)
echo   --port ^<n^>           Local UDP port used for STUN + punching -
echo                        pick your own for a stable firewall/
echo                        port-forward rule across restarts
echo                        (default: 51001)
echo   --peer-token ^<tok^>   A peer's token - repeat this flag once per
echo                        peer for a mesh of 3+. Skips the paste prompt.
echo   --session ^<file^>     Auto-reconnect on restart: saves this run's
echo                        peer tokens to ^<file^> so a crash/restart
echo                        doesn't need them re-pasted.
echo.
echo   No rendezvous/relay server anywhere - each side asks a public STUN
echo   server for its own address, packs it into a short token, and everyone
echo   in the mesh exchanges tokens directly (chat, voice, however). With
echo   no --peer-token, it prints your token, then waits for you to paste
echo   one peer's token per line (blank line to finish).
echo.
echo NOTE: --client and --decentralized need Wintun - download wintun.dll
echo       from https://www.wintun.net/ and place it next to
echo       ReVPN-engine.exe (install.bat does this for you), then run this
echo       as Administrator. Untested on real Windows hardware so far
echo       (built/run only under Wine, which has no Wintun driver to
echo       actually exercise it against).
echo.
echo NOTE: no --stress here - use python\ReVPN.py --stress instead.
exit /b 0

REM ============================================================================
REM :ENSURE_FIREWALL - make sure Windows Firewall allows ReVPN-engine.exe's
REM UDP traffic (both directions), adding the rule if it's missing.
REM
REM If we're not Administrator, netsh's "add rule" fails, which we take as
REM "need to elevate": re-launch this exact command line via UAC (the one
REM prompt the user sees - "allow this app to make changes") in a new
REM window and end this (non-elevated) instance. The elevated instance
REM comes back through here, netsh succeeds, the rule gets added silently,
REM and it falls through to run the rest of the script normally.
REM
REM Sets FW_RELAUNCHED=1 (in the caller, since this is `call`ed without its
REM own setlocal) when it just kicked off the elevated relaunch, so the
REM caller knows to stop instead of continuing unelevated.
REM ============================================================================
:ENSURE_FIREWALL
netsh advfirewall firewall show rule name="ReVPN-engine" >nul 2>&1
if not errorlevel 1 goto :eof

netsh advfirewall firewall add rule name="ReVPN-engine" dir=in action=allow program="%ENGINE%" protocol=UDP enable=yes >nul 2>&1
if errorlevel 1 (
    echo ReVPN: needs a one-time Windows Firewall exception for ReVPN-engine.exe.
    echo        Requesting Administrator - click "Yes" on the prompt...
    powershell -NoProfile -Command "Start-Process -FilePath 'cmd.exe' -ArgumentList '/c \"%~f0\" %*' -Verb RunAs" >nul 2>&1
    if errorlevel 1 (
        echo ReVPN: could not request elevation automatically.
        echo        Run this as Administrator yourself, or add the rule by hand:
        echo        Windows Defender Firewall -^> Advanced Settings -^> Inbound
        echo        Rules -^> New Rule -^> Program -^> "%ENGINE%" -^> Allow, UDP.
    )
    set "FW_RELAUNCHED=1"
    goto :eof
)

netsh advfirewall firewall add rule name="ReVPN-engine" dir=out action=allow program="%ENGINE%" protocol=UDP enable=yes >nul 2>&1

REM Windows Firewall blocks inbound ICMPv4/ICMPv6 Echo Request by default on
REM any new adapter (the "File and Printer Sharing - Echo Request" rule is
REM off out of the box). That has nothing to do with ReVPN-engine.exe's own
REM rule above - it blocks ping *through* the Wintun virtual adapter even
REM when the UDP tunnel itself is working fine. Allow it too so `ping` across
REM the mesh behaves like any other traffic.
netsh advfirewall firewall add rule name="ReVPN-ICMPv4" dir=in action=allow protocol=icmpv4:8,any >nul 2>&1
netsh advfirewall firewall add rule name="ReVPN-ICMPv6" dir=in action=allow protocol=icmpv6:8,any >nul 2>&1

echo ReVPN: added Windows Firewall rules for ReVPN-engine.exe ^(UDP, in+out^) and ping ^(ICMPv4/v6 echo^).
goto :eof
