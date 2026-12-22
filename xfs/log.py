"""What the XFS log still holds.

IRIX finishes changes in the log first and writes them to their place later; at
the next mount it repeats whatever is in the log from "tail" to "head".  The
writers here cannot do that, and clear the log because it would undo their own
changes.  That is only safe when nothing real is waiting in it.
"""

import struct

from pyirix.xfs.constants import XFSError
from pyirix.xfs.ondisk import fsblock_to_offset
from pyirix.xfs.superblock import zero_log

RECORD_MAGIC = b'\xfe\xed\xba\xbe'
UNMOUNT_FLAG = 0x20                 # operation flag of the unmount record
# An idle file system that stays mounted, as IRIX's root always is, ends with
# transactions of this type.  They repeat the root inode and change nothing.
TRANS_DUMMY1 = 27


class XFSLogNotEmptyError(XFSError):
    """The log holds changes that a write would throw away."""


def log_state(f, part_offset, sb):
    """Return (state, number of waiting transactions).

    state: 'empty' (no records), 'clean' (unmounted), 'idle' (only markers),
    'pending' (real changes, or something this code cannot read).
    """
    if not sb['sb_logstart'] or not sb['sb_logblocks']:
        return 'empty', 0
    f.seek(fsblock_to_offset(sb, part_offset, sb['sb_logstart']))
    log = f.read(sb['sb_logblocks'] * sb['sb_blocksize'])
    records = {}                    # lsn -> position
    at = log.find(RECORD_MAGIC)
    while at >= 0:
        if at % 512 == 0 and at + 512 <= len(log):
            records[struct.unpack_from('>Q', log, at + 16)[0]] = at
        at = log.find(RECORD_MAGIC, at + 4)
    if not records:
        return ('pending', 0) if any(log) else ('empty', 0)

    head = max(records)
    tail, = struct.unpack_from('>Q', log, records[head] + 24)
    last = _operations(log, records[head])
    if last is not None and len(last) == 1 and last[0][0] & UNMOUNT_FLAG:
        return 'clean', 0
    kinds, readable = [], tail in records
    for lsn, at in records.items():
        if lsn < tail:
            continue
        ops = _operations(log, at)
        if ops is None:
            readable = False
            continue
        kinds += [struct.unpack_from('>I', data, 4)[0] for _flags, data in ops
                  if len(data) >= 16 and data[:4] == b'TRAN']
    if readable and kinds and set(kinds) == {TRANS_DUMMY1}:
        return 'idle', 0
    return 'pending', len(kinds)


def _operations(log, at):
    """[(flags, data)] of the record at *at*, or None if it cannot be read."""
    version, length = struct.unpack_from('>2I', log, at + 8)
    count, = struct.unpack_from('>I', log, at + 40)
    header = 512
    if version & 2:
        size, = struct.unpack_from('>I', log, at + 320)
        header = 512 * max(1, -(-size // 32768))
    if version not in (1, 2) or header > 512 or length > 256 * 1024:
        return None
    start, room = at + header, (length + 511) // 512 * 512
    body = bytearray(log[start:start + room])
    body += log[:room - len(body)]              # the log is a ring
    if len(body) < room or room > 64 * 512:
        return None
    # The first word of each sector is replaced by the cycle number; the
    # original is in the header.
    for i in range(room // 512):
        body[i * 512:i * 512 + 4] = log[at + 44 + 4 * i:at + 48 + 4 * i]
    out, pos = [], 0
    for _ in range(count):
        if pos + 12 > length:
            return None
        size, _client, flags = struct.unpack_from('>IBB', body, pos + 4)
        out.append((flags, bytes(body[pos + 12:pos + 12 + size])))
        pos += 12 + size
    return out if pos <= length else None


def _pending(f, part_offset, sb):
    """Say what is waiting in the log, or None when a write may clear it."""
    if sb.get('_log_zeroed'):
        return None
    state, count = log_state(f, part_offset, sb)
    if state != 'pending':
        return None
    return f"{count} transactions" if count else "changes that cannot be read"


def require_empty_log(f, part_offset, sb):
    """Raise XFSLogNotEmptyError when a write would throw away changes."""
    waiting = _pending(f, part_offset, sb)
    if waiting:
        raise XFSLogNotEmptyError(
            f"the XFS log holds {waiting} IRIX has not written back, and this "
            f"write would lose them: boot IRIX on this disk once and shut it "
            f"down, or, on a disposable overlay only, discard them with "
            f"pyirix.xfs.discard_pending_log(f, part_offset, sb)")


def discard_pending_log(f, part_offset, sb):
    """The switch for disposable overlays: give up the changes in the log.

    Returns a line saying what was discarded, for the caller to log, or None
    when nothing was waiting (the image is then not touched).
    """
    waiting = _pending(f, part_offset, sb)
    if not waiting:
        return None
    zero_log(f, part_offset, sb)
    return f"discarded {waiting} waiting in the XFS log"
