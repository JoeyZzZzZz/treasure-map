/* Copy and path calls whose argument sources the extraction records (tests/integration/
 * test_copy_path_extraction.py): one function makes a command call only; the other makes the same
 * command call, then a copy, an openat (a directory descriptor first, the path second) and a
 * renameat (two paths, at arguments 1 and 3). Built with -fno-builtin so every call stays a call. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) int fx_cmd_only(void)
{
    return system(getenv("FX_CMD"));
}

__attribute__((noinline)) int fx_cmd_copy_path(char *dst, const char *old, size_t n)
{
    int rc = system(getenv("FX_CMD"));
    memcpy(dst, getenv("FX_SRC"), n);
    int fd = openat(AT_FDCWD, getenv("FX_PATH"), O_RDONLY);
    renameat(AT_FDCWD, old, AT_FDCWD, getenv("FX_NEW"));
    return rc + fd;
}
