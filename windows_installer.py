"""Install Sentry Admin and its Start menu shortcut for this Windows user."""

import os
import subprocess
import tempfile
import tkinter as tk
import zipfile
from pathlib import Path
from tkinter import messagebox


PAYLOAD = Path(__file__).with_name('sentry-admin.zip')
SHORTCUT_SCRIPT = '''Set shell = CreateObject("WScript.Shell")
Set link = shell.CreateShortcut(shell.SpecialFolders("Programs") & "\\Sentry Admin.lnk")
link.TargetPath = WScript.Arguments(0)
link.WorkingDirectory = WScript.Arguments(1)
link.Description = "Sentry Administration"
link.Save
'''


def shortcut(directory, working):
    script = working / 'shortcut.vbs'
    script.write_text(SHORTCUT_SCRIPT, encoding='ascii')
    wscript = Path(os.environ['SystemRoot']) / 'System32' / 'wscript.exe'
    result = subprocess.run([str(wscript), '//B', '//NoLogo', str(script),
                             str(directory / 'Sentry Admin.exe'), str(directory)],
                            creationflags=subprocess.CREATE_NO_WINDOW, timeout=30)
    if result.returncode:
        raise OSError('Windows could not create the Sentry Admin Start menu shortcut.')


def install(parent):
    parent.mkdir(parents=True, exist_ok=True)
    target = parent / 'application'
    with tempfile.TemporaryDirectory(prefix='sentry-install-', dir=parent) as temporary:
        staging = Path(temporary)
        new = staging / 'application'
        previous = staging / 'previous'
        with zipfile.ZipFile(PAYLOAD) as bundle:
            bundle.extractall(new)
        if not (new / 'Sentry Admin.exe').is_file():
            raise ValueError('The installer bundle is missing Sentry Admin.')
        if target.exists():
            target.rename(previous)
        try:
            new.rename(target)
            shortcut(target, staging)
        except (OSError, subprocess.SubprocessError):
            if target.exists():
                target.rename(new)
            if previous.exists():
                previous.rename(target)
            raise


def main():
    root = tk.Tk()
    root.withdraw()
    try:
        if messagebox.askokcancel('Install Sentry Admin',
                                  'Install Sentry Admin and add a shortcut to the Start menu?', parent=root):
            install(Path(os.environ['LOCALAPPDATA']) / 'Sentry')
            messagebox.showinfo('Sentry Admin installed', 'Open Sentry Admin from the Start menu.', parent=root)
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        messagebox.showerror('Sentry Admin setup failed',
                             f'{error}\n\nIf Admin is running, close it and run Setup again.', parent=root)
    finally:
        root.destroy()


if __name__ == '__main__':
    main()
