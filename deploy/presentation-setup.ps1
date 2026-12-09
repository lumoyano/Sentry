param(
    [string]$PiAddress = '192.168.8.128',
    [string]$PiUser = 'redleader',
    [switch]$Restore
)

$ErrorActionPreference = 'Stop'
if ($PiAddress -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$' -or $PiUser -notmatch '^[A-Za-z0-9_][A-Za-z0-9_.-]*$') {
    throw 'Enter the Pi IPv4 address or hostname and the Pi SSH username.'
}
$ssh = Get-Command ssh.exe -ErrorAction SilentlyContinue
if (-not $ssh) {
    throw 'The Windows OpenSSH Client is required.'
}
$sshOptions = @('-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=ask')
if ($PiAddress -eq '192.168.8.128') {
    $knownHosts = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh/known_hosts'
    if (Test-Path -LiteralPath $knownHosts) {
        & ssh-keygen.exe -F $PiAddress -f $knownHosts *> $null
        $hasWorkKey = $LASTEXITCODE -eq 0
        & ssh-keygen.exe -F '192.168.1.128' -f $knownHosts *> $null
        if (-not $hasWorkKey -and $LASTEXITCODE -eq 0) {
            $sshOptions += @('-o', 'HostKeyAlias=192.168.1.128')
        }
    }
}

$program = @'
import fcntl
import http.client
import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path

HOME = Path.home() / 'sentry-wifi'
BACKUP = HOME / 'presentation-roles.json'
PROFILE = 'Sentry Management'
PRESENTATION = {'eth0': 'sentry', 'wlan0': 'admin'}


def nmcli(*args, sudo=False):
    command = (['sudo', '-n'] if sudo else []) + ['nmcli', '--escape', 'no', *args]
    return subprocess.run(command, capture_output=True, check=True, timeout=12, text=True).stdout.strip()


def addresses(interface):
    result = nmcli('-g', 'IP4.ADDRESS', 'device', 'show', interface)
    return [str(ipaddress.IPv4Interface(line).ip) for line in result.splitlines() if line]


def admin(endpoint, body=None):
    port = 8766
    token = (HOME / '.admin-token').read_text(encoding='ascii').strip()
    headers = {'Authorization': 'Bearer ' + token}
    if body is not None:
        headers.update({'Origin': f'http://127.0.0.1:{port}', 'Content-Type': 'application/json'})
    client = http.client.HTTPConnection('127.0.0.1', port, timeout=120)
    try:
        client.request('GET' if body is None else 'POST', '/admin/api/' + endpoint,
                       body=json.dumps(body) if body is not None else None, headers=headers)
        response = client.getresponse()
        data = json.load(response)
        if response.status != 200:
            raise ValueError(data.get('error', f'Admin returned HTTP {response.status}.'))
        return data
    finally:
        client.close()


def save_previous(roles):
    try:
        fd = os.open(BACKUP, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        if json.loads(BACKUP.read_text(encoding='utf-8')) != roles:
            raise ValueError('A previous presentation backup already exists. Check the roles in Admin before retrying.')
        return
    with os.fdopen(fd, 'w', encoding='utf-8') as file:
        json.dump(roles, file)


def change_roles(roles):
    admin('action', {'action': 'roles', 'roles': roles})
    operating = admin('workspace')['operating']
    if operating['roles'] != roles or operating.get('error'):
        raise ValueError(operating.get('error') or 'Admin did not report the requested roles.')


def main(restore):
    connected = os.environ.get('SSH_CONNECTION', '').split()
    if len(connected) != 4 or connected[2] not in addresses('eth0'):
        raise ValueError("Connect this PC to the Opal Wi-Fi and use the Pi's Ethernet address, then run the script again.")
    operating = admin('workspace').get('operating')
    if not operating:
        raise ValueError('The Pi needs the supervised Sentry Admin release with interface role management.')
    roles = operating.get('saved_roles', operating['roles'])
    setup_active = (operating.get('setup') or {}).get('active', False)
    if restore:
        if setup_active:
            raise ValueError('Exit Setup Mode in Admin before restoring the pre-presentation roles.')
        if not BACKUP.is_file():
            raise ValueError('There is no saved pre-presentation role backup on the Pi.')
        previous = json.loads(BACKUP.read_text(encoding='utf-8'))
        if roles != PRESENTATION and roles != previous:
            raise ValueError('The roles were edited after presentation setup. Review them in Admin before restoring.')
        if roles != previous:
            change_roles(previous)
        BACKUP.unlink()
        print('Restored the pre-presentation interface roles.', flush=True)
        return

    profile = ('connection', 'show', 'id', PROFILE)
    ssid = nmcli('-g', '802-11-wireless.ssid', *profile)
    mode = nmcli('-g', '802-11-wireless.mode', *profile)
    security = nmcli('-g', '802-11-wireless-security.key-mgmt', *profile)
    if not ssid or mode != 'ap' or security not in ('wpa-psk', 'sae'):
        raise ValueError('The Pi is missing its password-protected Sentry Management hotspot profile.')
    password = nmcli('--show-secrets', '-g', '802-11-wireless-security.psk', *profile, sudo=True)
    if not password:
        raise ValueError('The management hotspot password could not be read on the Pi.')
    if setup_active:
        if operating['roles'] != PRESENTATION:
            raise ValueError('Setup Mode is active, but its hotspot did not start. Check the Admin status.')
    elif roles != PRESENTATION:
        save_previous(roles)
        change_roles(PRESENTATION)
    elif operating.get('error') or nmcli('-g', 'GENERAL.CONNECTION', 'device', 'show', 'wlan0') != PROFILE:
        change_roles(PRESENTATION)

    live = nmcli('-g', 'GENERAL.CONNECTION', 'device', 'show', 'wlan0')
    admin_ips = addresses('wlan0')
    if live != PROFILE or not admin_ips:
        raise ValueError('The role change was saved, but NetworkManager did not report an active hotspot address.')
    print('\nPresentation setup is ready.', flush=True)
    print(f'Management Wi-Fi: {ssid}', flush=True)
    print(f'Wi-Fi password:   {password}', flush=True)
    print(f'Pi address for Admin on that Wi-Fi: {", ".join(admin_ips)}', flush=True)
    print('Ethernet remains assigned to Sentry. The Pi will keep broadcasting when this PC switches networks.', flush=True)


try:
    with (HOME / '.presentation-roles.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        main(sys.argv[1] == 'restore')
except subprocess.CalledProcessError as error:
    command = 'sudo/NetworkManager' if error.cmd[0] == 'sudo' else 'NetworkManager'
    print(f'Presentation setup stopped because {command} could not read the required Pi settings.', file=sys.stderr)
    sys.exit(1)
except (ValueError, OSError, KeyError, http.client.HTTPException, subprocess.TimeoutExpired) as error:
    print(f'Presentation setup stopped. {error}', file=sys.stderr)
    sys.exit(1)
'@

$payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($program))
$mode = if ($Restore) { 'restore' } else { 'prepare' }
Write-Host "Connecting to $PiAddress as $PiUser. Enter your Pi SSH password if prompted."
& $ssh.Source @sshOptions "$PiUser@$PiAddress" "printf %s $payload | base64 -d | python3 - $mode"
exit $LASTEXITCODE
