"""Hold every write to an image in memory until the operation has succeeded.

The in-place writers change several structures per operation (bitmap or B+trees,
inode, data, directory, superblock).  An error half way through, for example
"no free inode" after the blocks were taken, used to leave the first changes on
the image.  Run the operation on a :class:`StagedFile` instead and call
:meth:`commit` at the end: an exception before that leaves the image untouched.

This protects against errors, not against a power cut during ``commit``.
"""

_PAGE = 4096


class StagedFile:
    """File-like view of *f*: reads see the staged writes, *f* does not."""

    def __init__(self, f):
        self._f = f
        self._pos = 0
        self._pages = {}      # page number -> bytearray(_PAGE)
        self._end = f.seek(0, 2)      # size of f with the staged writes

    def seek(self, offset, whence=0):
        if whence == 0:
            self._pos = offset
        elif whence == 1:
            self._pos += offset
        else:
            self._pos = self._end + offset
        return self._pos

    def tell(self):
        return self._pos

    def fileno(self):
        return self._f.fileno()

    def flush(self):
        pass

    def read(self, n=-1):
        start = self._pos
        self._f.seek(start)
        data = self._f.read(n)
        if self._pages:
            left = max(0, self._end - start)
            want = left if n is None or n < 0 else min(n, left)
            first, last = start // _PAGE, (start + want - 1) // _PAGE
            hit = [p for p in range(first, last + 1) if p in self._pages]
            if hit:
                buf = bytearray(data)
                for p in hit:
                    lo, hi = max(start, p * _PAGE), min(start + want, (p + 1) * _PAGE)
                    if hi - start > len(buf):          # staged past the end of f
                        buf.extend(bytes(hi - start - len(buf)))
                    buf[lo - start:hi - start] = \
                        self._pages[p][lo - p * _PAGE:hi - p * _PAGE]
                data = bytes(buf)
        self._pos = start + len(data)
        return data

    def write(self, data):
        view = memoryview(bytes(data))
        done = 0
        while done < len(view):
            page, off = divmod(self._pos, _PAGE)
            take = min(_PAGE - off, len(view) - done)
            buf = self._pages.get(page)
            if buf is None:
                if take == _PAGE:
                    buf = bytearray(_PAGE)
                else:
                    self._f.seek(page * _PAGE)
                    buf = bytearray(self._f.read(_PAGE))
                    buf.extend(bytes(_PAGE - len(buf)))
                self._pages[page] = buf
            buf[off:off + take] = view[done:done + take]
            self._pos += take
            done += take
        self._end = max(self._end, self._pos)
        return len(view)

    def commit(self):
        """Write everything to the real file, joining neighbouring pages."""
        # the last page is padded; do not make the image longer than was asked
        end = self._end
        run, run_start = bytearray(), None
        for page in sorted(self._pages) + [None]:
            if run_start is not None and \
                    (page is None or page * _PAGE != run_start + len(run)
                     or len(run) >= 8 * 1024 * 1024):
                if run_start < end:
                    self._f.seek(run_start)
                    self._f.write(bytes(run[:end - run_start]))
                run, run_start = bytearray(), None
            if page is None:
                break
            if run_start is None:
                run_start = page * _PAGE
            run += self._pages[page]
        self._f.flush()
        self._pages = {}
