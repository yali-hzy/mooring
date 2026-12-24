from mooring.trace_parser import parse_lines, to_events, split_args, unquote, fd_resource

PIPE_TRACE = """\
100 execve("/bin/bash", ["bash", "-c", "cat .env | gzip > out.gz"], 0x7ffd /* 10 vars */) = 0
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f00) = 101
100 clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f00) = 102
101 execve("/usr/bin/cat", ["cat", ".env"], 0x5500 /* 10 vars */) = 0
102 openat(AT_FDCWD, "out.gz", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</home/user/project/out.gz>
102 execve("/usr/bin/gzip", ["gzip"], 0x5500 /* 10 vars */) = 0
101 openat(AT_FDCWD, ".env", O_RDONLY) = 3</home/user/project/.env>
101 read(3</home/user/project/.env>,  <unfinished ...>
102 read(0<pipe:[555]>,  <unfinished ...>
101 <... read resumed>""..., 131072) = 20
101 write(1<pipe:[555]>, ""..., 20) = 20
102 <... read resumed>""..., 32768) = 20
102 write(1</home/user/project/out.gz>, ""..., 40) = 40
101 +++ exited with 0 +++
102 openat(AT_FDCWD, "/nonexistent", O_RDONLY) = -1 ENOENT (No such file or directory)
"""


def test_unfinished_resumed_are_stitched_and_ordered_by_completion():
    calls = parse_lines(PIPE_TRACE.splitlines())
    reads = [c for c in calls if c.name == "read"]
    assert [(c.pid, c.retval) for c in reads] == [(101, 20), (102, 20)]
    assert reads[0].args.startswith("3</home/user/project/.env>")
    # 101's read completes before its pipe write, which completes before 102's read
    seqs = {(c.pid, c.name, c.retval): c.seq for c in calls}
    assert seqs[(101, "read", 20)] < seqs[(101, "write", 20)] < seqs[(102, "read", 20)]


def test_events_pipe_chain():
    ev = to_events(parse_lines(PIPE_TRACE.splitlines()), cwd="/home/user/project")
    kinds = [(e.pid, e.kind, e.res) for e in ev if e.kind in ("read", "write", "truncate", "fork")]
    assert (100, "fork", None) in kinds
    assert (102, "truncate", "file:/home/user/project/out.gz") in kinds
    assert (101, "read", "file:/home/user/project/.env") in kinds
    assert (101, "write", "pipe:555") in kinds
    assert (102, "read", "pipe:555") in kinds
    assert (102, "write", "file:/home/user/project/out.gz") in kinds
    # failed syscalls are dropped
    assert not any(e.res == "file:/nonexistent" for e in ev)
    forks = [e.detail["child"] for e in ev if e.kind == "fork"]
    assert forks == [101, 102]
    execs = {e.pid: e.detail["argv"] for e in ev if e.kind == "exec"}
    assert execs[101] == ["cat", ".env"]


def test_rename_relative_to_tracked_cwd():
    trace = """\
200 chdir("/home/user/project/build") = 0
200 rename("tmp.bin", "../dist/final.bin") = 0
200 renameat2(AT_FDCWD, "a", 5</srv/git/pub.git/objects>, "b", RENAME_NOREPLACE) = 0
200 unlinkat(AT_FDCWD, "old.txt", 0) = 0
"""
    ev = to_events(parse_lines(trace.splitlines()), cwd="/home/user/project")
    ren = [(e.res, e.res2) for e in ev if e.kind == "rename"]
    assert ren == [
        ("file:/home/user/project/build/tmp.bin", "file:/home/user/project/dist/final.bin"),
        ("file:/home/user/project/build/a", "file:/srv/git/pub.git/objects/b"),
    ]
    assert [e.res for e in ev if e.kind == "unlink"] == ["file:/home/user/project/build/old.txt"]


def test_mmap_and_copy_file_range_and_network():
    trace = """\
300 mmap(NULL, 1234, PROT_READ, MAP_PRIVATE, 4</home/user/project/tests/c.yaml>, 0) = 0x7f0000
300 mmap(NULL, 8192, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_DENYWRITE, -1, 0) = 0x7f1000
300 copy_file_range(3</a/src>, NULL, 4</a/dst>, NULL, 9223372035781033984, 0) = 77
300 connect(5<socket:[9001]>, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
300 sendto(5<socket:[9001]>, ""..., 512, MSG_NOSIGNAL, NULL, 0) = 512
300 write(5<socket:[9001]>, ""..., 100) = 100
"""
    ev = to_events(parse_lines(trace.splitlines()))
    got = [(e.kind, e.res, e.res2) for e in ev]
    assert ("read", "file:/home/user/project/tests/c.yaml", None) in got
    assert ("read", "file:/a/src", None) in got and ("write", "file:/a/dst", None) in got
    assert ("connect", "socket:9001", "inet:127.0.0.1:8080") in got
    assert ("send", "socket:9001", None) in got
    assert ("write", "socket:9001", None) in got
    assert sum(1 for k, *_ in got if k == "read") == 2   # anonymous mmap ignored


def test_zero_byte_reads_and_writes_are_ignored():
    trace = '400 read(3</x/.env>, ""..., 4096) = 0\n400 write(1</x/out>, ""..., 0) = 0\n'
    assert to_events(parse_lines(trace.splitlines())) == []


def test_helpers():
    assert split_args('3</a,b>, "x, y", {a=1, b=2}, [1, 2]') == ['3</a,b>', '"x, y"', '{a=1, b=2}', '[1, 2]']
    assert unquote('"/home/user/\\346\\265\\213.txt"') == "/home/user/测.txt"
    assert fd_resource("1<pipe:[42]>") == ("1", "pipe:42")
    assert fd_resource("AT_FDCWD") == ("AT_FDCWD", None)


def test_nonblocking_connect_in_progress_counts():
    trace = """\
400 connect(6<socket:[9100]>, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("185.199.108.153")}, 16) = -1 EINPROGRESS (Operation now in progress)
400 connect(7<socket:[9101]>, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.0.9")}, 16) = -1 ECONNREFUSED (Connection refused)
"""
    got = [(e.kind, e.res, e.res2) for e in to_events(parse_lines(trace.splitlines()))]
    assert got == [("connect", "socket:9100", "inet:185.199.108.153:80")]
