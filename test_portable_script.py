import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import portable_script


@unittest.skipUnless(sys.platform.startswith('linux'), 'requires Linux Bash and process groups')
class PortableScriptTest(unittest.TestCase):
    def test_local_bash_file_captures_output_and_honors_deadline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'portable-diagnostic.sh'
            path.write_text('printf "%s" "$SENTRY_INTERFACE"\nexit 3\n', encoding='utf-8')
            report = portable_script.run(path, 'eth0', 1, threading.Event())
            self.assertEqual((report['state'], report['output'], report['exit_status']), ('failed', 'eth0', 3))
            path.write_text('printf ready\nsleep 10\n', encoding='utf-8')
            with patch('portable_script.SCRIPT_TIMEOUT', .2):
                report = portable_script.run(path, 'eth0', 1, threading.Event())
            self.assertEqual((report['state'], report['reason'], report['output']), ('aborted', 'time_limit', 'ready'))
