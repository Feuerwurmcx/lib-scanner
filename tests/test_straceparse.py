import os
import pathlib

import pytest

from libscanner.pod.straceparse import Event, LineParser


def feed_all(lines):
    p = LineParser()
    return p, [e for e in (p.feed(l) for l in lines) if e]


def test_exec_absolute():
    _, ev = feed_all(['17 execve("/usr/bin/ls", ["ls", "/"], 0x7ffd /* 12 vars */) = 0'])
    assert ev == [Event(17, "exec", "/usr/bin/ls", True)]


def test_exec_relative_is_unresolved():
    _, ev = feed_all(['17 execve("./bin/start.sh", ["./bin/start.sh"], 0x7ffd /* 3 vars */) = 0'])
    assert ev == [Event(17, "exec", "./bin/start.sh", False)]


def test_failed_exec_is_skipped():
    _, ev = feed_all(['17 execve("/nope", ["x"], 0x7ffd /* 3 vars */) = -1 ENOENT (No such file or directory)'])
    assert ev == []


def test_open_uses_fd_path():
    _, ev = feed_all(['17 openat(AT_FDCWD, "rel/data.txt", O_RDONLY) = 4</home/app/rel/data.txt>'])
    assert ev == [Event(17, "open", "/home/app/rel/data.txt", True)]


def test_open_without_fd_path_relative_is_unresolved():
    _, ev = feed_all(['17 openat(AT_FDCWD, "rel/data.txt", O_RDONLY) = 4'])
    assert ev == [Event(17, "open", "rel/data.txt", False)]


def test_open_without_fd_path_absolute_is_resolved():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 4'])
    assert ev == [Event(17, "open", "/etc/hosts", True)]


def test_deleted_suffix_is_removed():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/tmp/x", O_RDONLY) = 4</tmp/x (deleted)>'])
    assert ev == [Event(17, "open", "/tmp/x", True)]


def test_non_path_fd_info_falls_back_to_argument():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/proc/self/fd/3", O_RDONLY) = 4<anon_inode:[eventfd]>'])
    assert ev == [Event(17, "open", "/proc/self/fd/3", True)]


def test_unfinished_and_resumed():
    _, ev = feed_all(['18 openat(AT_FDCWD, "/etc/hosts", O_RDONLY <unfinished ...>',
                      '19 execve("/usr/bin/ls", ["ls"], 0x7 /* 1 var */) = 0',
                      '18 <... openat resumed>) = 5</etc/hosts>'])
    assert ev == [Event(19, "exec", "/usr/bin/ls", True), Event(18, "open", "/etc/hosts", True)]


def test_unfinished_execve_resumed():
    p, ev = feed_all(['20 execve("/usr/bin/ls", ["ls"], 0x7 /* 1 var */ <unfinished ...>',
                      '20 <... execve resumed>) = 0'])
    assert ev == [Event(20, "exec", "/usr/bin/ls", True)]
    assert p.unparsed == 0


def test_resumed_with_flags_continuation():
    _, ev = feed_all(['21 openat(AT_FDCWD, "/etc/hosts", <unfinished ...>',
                      '21 <... openat resumed>O_RDONLY|O_DIRECTORY) = 5</etc/hosts>'])
    assert ev == []


def test_resumed_without_pending_is_unparsed():
    p, ev = feed_all(['21 <... openat resumed>) = 5</etc/hosts>'])
    assert ev == [] and p.unparsed == 1


def test_resumed_of_untracked_call_is_ignored():
    p, ev = feed_all(['21 <... read resumed>"abc", 3) = 3'])
    assert ev == [] and p.unparsed == 0


def test_directory_open_is_skipped():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/usr/lib64", O_RDONLY|O_CLOEXEC|O_DIRECTORY) = 3</usr/lib64>'])
    assert ev == []


def test_failed_call_is_skipped():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/nope", O_RDONLY) = -1 ENOENT (No such file or directory)'])
    assert ev == []


def test_escapes_spaces_and_umlauts():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/tmp/sp ace/\\303\\244.txt", O_RDONLY) = 3</tmp/sp ace/\\303\\244.txt>'])
    assert ev[0].path == "/tmp/sp ace/ä.txt"


def test_escapes_in_argument_without_fd_path():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/t/a\\"b\\\\c\\n\\t\\x41\\101", O_RDONLY) = 3'])
    assert ev[0].path == '/t/a"b\\c\n\tAA'


def test_invalid_utf8_survives_with_surrogateescape():
    _, ev = feed_all(['17 openat(AT_FDCWD, "/t/\\377", O_RDONLY) = 3'])
    assert ev[0].path == "/t/\udcff"


def test_ignorable_lines_are_not_unparsed():
    p, ev = feed_all(['17 +++ exited with 0 +++', '17 --- SIGCHLD {si_signo=SIGCHLD} ---', ''])
    assert ev == [] and p.unparsed == 0


def test_untracked_syscall_is_ignored():
    p, ev = feed_all(['17 exit_group(0) = ?'])
    assert ev == [] and p.unparsed == 0


def test_garbage_counts_as_unparsed():
    p, _ = feed_all(['das ist keine strace-zeile'])
    assert p.unparsed == 1 and p.lines == 1


def test_truncated_string_counts_as_unparsed():
    p, ev = feed_all(['17 openat(AT_FDCWD, "/very/long"..., O_RDONLY) = 3</very/long/x>'])
    assert ev == [] and p.unparsed == 1


def test_unterminated_string_counts_as_unparsed():
    p, ev = feed_all(['17 openat(AT_FDCWD, "/abc'])
    assert ev == [] and p.unparsed == 1


# --- line shapes of real strace 5.x - 6.x --------------------------------

def test_decorated_dirfd_cwd():
    _, ev = feed_all(['17 openat(AT_FDCWD</home/app>, "rel.txt", O_RDONLY) = 4</home/app/rel.txt>'])
    assert ev == [Event(17, "open", "/home/app/rel.txt", True)]


def test_decorated_dirfd_number():
    _, ev = feed_all(['17 openat(5</usr/lib64>, "libz.so.1", O_RDONLY|O_CLOEXEC) = 6</usr/lib64/libz.so.1>'])
    assert ev == [Event(17, "open", "/usr/lib64/libz.so.1", True)]


def test_plain_open():
    _, ev = feed_all(['17 open("/etc/hosts", O_RDONLY) = 3</etc/hosts>'])
    assert ev == [Event(17, "open", "/etc/hosts", True)]


def test_plain_open_directory_skipped():
    _, ev = feed_all(['17 open("/etc", O_RDONLY|O_DIRECTORY) = 3</etc>'])
    assert ev == []


def test_openat2_struct_flags():
    _, ev = feed_all(['17 openat2(AT_FDCWD, "/etc/hosts", {flags=O_RDONLY|O_CLOEXEC, '
                      'resolve=RESOLVE_NO_SYMLINKS}, 24) = 3</etc/hosts>'])
    assert ev == [Event(17, "open", "/etc/hosts", True)]


def test_openat2_directory_skipped():
    _, ev = feed_all(['17 openat2(AT_FDCWD, "/etc", {flags=O_RDONLY|O_DIRECTORY, '
                      'resolve=RESOLVE_NO_SYMLINKS}, 24) = 3</etc>'])
    assert ev == []


def test_execveat_absolute():
    _, ev = feed_all(['17 execveat(AT_FDCWD, "/usr/bin/ls", ["ls"], 0x7ffd /* 3 vars */, 0) = 0'])
    assert ev == [Event(17, "exec", "/usr/bin/ls", True)]


def test_execveat_empty_path_uses_fd_path():
    _, ev = feed_all(['17 execveat(5</usr/bin/ls>, "", ["ls"], 0x7 /* 1 var */, AT_EMPTY_PATH) = 0'])
    assert ev == [Event(17, "exec", "/usr/bin/ls", True)]


def test_execveat_empty_path_without_fd_path_is_unparsed():
    p, ev = feed_all(['17 execveat(5, "", ["ls"], 0x7 /* 1 var */, AT_EMPTY_PATH) = 0'])
    assert ev == []
    assert p.unparsed == 1


def test_path_with_gt_comma_and_return_marker():
    path = "/tmp/we>ird, name) = 5</x>"
    p, ev = feed_all(['17 openat(AT_FDCWD, "%s", O_RDONLY) = 3<%s>' % (path, path)])
    assert ev == [Event(17, "open", path, True)]
    assert p.unparsed == 0


def test_path_with_special_chars_without_fd_path():
    path = '/tmp/a, "b" ) = 0'
    escaped = path.replace('"', '\\"')
    _, ev = feed_all(['17 execve("%s", ["x"], 0x7 /* 1 var */) = 0' % escaped])
    assert ev == [Event(17, "exec", path, True)]


def test_decorated_dirfd_with_special_chars():
    _, ev = feed_all(['17 openat(5</a, b>/c>, "x", O_RDONLY) = 6</a, b>/c>/x>'])
    assert ev == [Event(17, "open", "/a, b>/c>/x", True)]


def test_real_fixture_parses_cleanly():
    fixture = pathlib.Path(__file__).parent / "fixtures" / "strace-5.14.txt"
    if not fixture.exists():
        pytest.skip("fixture not captured yet (needs Docker)")
    p, ev = feed_all(fixture.read_text().splitlines())
    assert p.unparsed == 0
    assert any(e.kind == "exec" and e.path.endswith("/ls") for e in ev)
    # -y gives the real file behind the soname link: libsqlite3.so.0 points at
    # libsqlite3.so.3.53.2 in the BCI image, so only the prefix is stable
    assert any(os.path.basename(e.path).startswith("libsqlite3.so") for e in ev)
