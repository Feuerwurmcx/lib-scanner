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


# --- more real strace 5.14 traces --------------------------------------------
# Captured in a container (--user 1000:1000 --cap-drop ALL --security-opt
# no-new-privileges) with the starter's options (run.STRACE_OPTS), except the
# "-no-z" files, which were captured without -z to show what -z hides. Lines
# are trimmed, never edited.

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def feed_fixture(name):
    return feed_all((FIXTURES / name).read_text(encoding="utf-8").splitlines())


def test_real_several_processes_interleave_without_unfinished_lines():
    # sh -c 'ls / & cat /etc/hostname & head -c1 /etc/os-release & wait':
    # with -z strace 5.14 prints each call only once it has returned, so the
    # lines of the three children interleave but none is split.
    p, ev = feed_fixture("strace-5.14-multi.txt")
    assert p.unparsed == 0
    execs = {(e.pid, e.path) for e in ev if e.kind == "exec"}
    assert execs == {(15, "/usr/bin/sh"), (16, "/usr/bin/ls"), (17, "/usr/bin/cat"), (18, "/usr/bin/head")}
    assert Event(18, "open", "/etc/os-release", True) in ev


def test_real_exec_from_thread_without_z_gives_the_exec():
    # without -z: the thread (15) prints the call with "<pid changed to 14 ...>",
    # the leader reports "superseded" and a resumed line with a garbage result
    p, ev = feed_fixture("strace-5.14-thread-exec-no-z.txt")
    assert Event(14, "exec", "/usr/bin/true", True) in ev
    assert p.unparsed == 0


def test_real_exec_from_thread_with_z_is_not_lost_silently():
    # with -z (the starter's options) strace 5.14 prints no execve line at all
    # for an exec from a non-main thread, only "superseded": a program ran and
    # the trace does not say which one. That must count, never vanish.
    p, ev = feed_fixture("strace-5.14-thread-exec.txt")
    assert [e for e in ev if e.kind == "exec"] == [Event(21, "exec", "/usr/local/bin/python3", True)]
    assert p.unparsed == 1


def test_superseded_completes_an_unfinished_exec_of_the_thread():
    p, ev = feed_all(['15 execve("/usr/bin/true", ["true"], 0x7 /* 1 var */ <unfinished ...>',
                      '14 +++ superseded by execve in pid 15 +++',
                      '14 <... execve resumed>) = 0'])
    assert ev == [Event(14, "exec", "/usr/bin/true", True)]
    assert p.unparsed == 0


def test_superseded_ignores_a_pending_open_of_the_thread():
    p, ev = feed_all(['15 openat(AT_FDCWD, "/etc/hosts", O_RDONLY <unfinished ...>',
                      '14 +++ superseded by execve in pid 15 +++'])
    assert ev == [] and p.unparsed == 1


def test_real_fexecve_uses_the_fd_path():
    p, ev = feed_fixture("strace-5.14-fexecve.txt")
    assert Event(31, "exec", "/usr/bin/true", True) in ev
    assert p.unparsed == 0


def test_real_execveat_relative_to_a_directory_fd():
    # execveat(3</usr/bin>, "true", ...) runs /usr/bin/true, not ./true
    p, ev = feed_fixture("strace-5.14-execveat-dirfd.txt")
    assert Event(37, "exec", "/usr/bin/true", True) in ev
    assert p.unparsed == 0


def test_execveat_relative_to_cwd_stays_relative():
    _, ev = feed_all(['17 execveat(AT_FDCWD, "bin/x", ["x"], 0x7 /* 1 var */, 0) = 0'])
    assert ev == [Event(17, "exec", "bin/x", False)]


def test_real_relative_command_and_shebang_script():
    # the interpreter of ./script.sh never appears in the trace: the recorder
    # reads the shebang; the script itself is the exec
    p, ev = feed_fixture("strace-5.14-relative-shebang.txt")
    assert p.unparsed == 0
    assert ev[0] == Event(43, "exec", "./script.sh", False)
    assert Event(43, "open", "/tmp/w/script.sh", True) in ev
    assert Event(43, "exec", "/usr/bin/cat", True) in ev


def test_real_space_and_umlaut():
    p, ev = feed_fixture("strace-5.14-space-umlaut.txt")
    assert p.unparsed == 0
    assert ev[0] == Event(28, "exec", "./sp ace/ä run.sh", False)
    assert Event(28, "open", "/tmp/w/sp ace/ä run.sh", True) in ev
    assert Event(29, "open", "/tmp/w/sp ace/ä.txt", True) in ev


def test_real_killed_process_leaves_no_line():
    # sh -c 'kill -9 $$': with -qq strace prints nothing about the kill
    p, ev = feed_fixture("strace-5.14-killed.txt")
    assert p.unparsed == 0 and ev[0] == Event(54, "exec", "/usr/bin/sh", True)


def test_real_exit_with_an_unfinished_call():
    # a thread blocks in openat on a FIFO while the process exits: with -z the
    # call never shows up; without -z it ends in "= ?". Neither is an event.
    for name in ("strace-5.14-exit-unfinished.txt", "strace-5.14-exit-unfinished-no-z.txt"):
        p, ev = feed_fixture(name)
        assert p.unparsed == 0, name
        assert not any("fifo" in e.path for e in ev), name
