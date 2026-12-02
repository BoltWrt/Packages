"""Generate synthetic archives for backup.lua; no production configuration."""
import gzip
import io
from pathlib import Path
import sys
import tarfile

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
client = b"config global 'main'\n option enabled '0'\n"
server = b"config global 'main'\n option enabled '0'\n"
entries = [('etc/config/passwall2', client), ('etc/config/passwall2_server', server), ('usr/share/passwall2/domains_excluded', b'example.com\n')]

def archive(name, members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as tf:
        for member in members:
            filename, data, *kind = member
            info = tarfile.TarInfo(filename)
            info.mode = 0o600
            if kind:
                info.type, info.linkname = kind
                tf.addfile(info)
            else:
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
    (out / (name + '.gz')).write_bytes(gzip.compress(buffer.getvalue(), mtime=0))

archive('valid', entries)
runtime = b"".join((" option " + key + " 'foreign-state'\n").encode() for key in ('dnsmasq_servers', 'dnsmasq_dns_redirect', 'dnsmasq_noresolv', 'dnsmasq_resolvfile', 'dnsmasq_runtime_resolvfile', 'dnsmasq_restart_pending'))
archive('ownership', [('etc/config/passwall2', client + runtime)] + entries[1:])
archive('traversal', entries + [('../escaped', b'bad')])
archive('absolute', [('/etc/config/passwall2', client)])
archive('symlink', [('etc/config/passwall2', b'', tarfile.SYMTYPE, '/etc/shadow')])
archive('hardlink', [('etc/config/passwall2', b'', tarfile.LNKTYPE, '/etc/shadow')])
archive('duplicate', entries + entries[:1])
archive('unknown', entries + [('etc/shadow', b'bad')])
archive('empty', [])
archive('invalid-uci', [('etc/config/passwall2', b"config global 'unterminated\n")])
archive('oversized', [('etc/config/passwall2', b'A' * (25 * 1024 * 1024))])
# Incompressible valid text forces a genuine multi-chunk upload.
import random
rng = random.Random(7)
text = ''.join(rng.choices('0123456789abcdef', k=220000)).encode()
archive('multipart', entries[:2] + [('usr/share/passwall2/domains_excluded', text)])
(out / 'truncated.gz').write_bytes((out / 'valid.gz').read_bytes()[:-8])
print('Created bounded synthetic backup fixtures')
