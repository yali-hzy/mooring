from mooring.taint import Sink, propagate
from mooring.trace_parser import parse_lines, to_events

from test_trace_parser import PIPE_TRACE

ENV = "file:/home/user/project/.env"
SOURCES = {ENV: {"env:API_KEY"}}
PUB = Sink("public-repo", "public", dir="/srv/git/public.git")
API = Sink("internal-api", "internal", addr="inet:127.0.0.1:8080")


def run(trace, cwd="/home/user/project", sinks=(PUB, API)):
    return propagate(to_events(parse_lines(trace.splitlines()), cwd), SOURCES, list(sinks))


def test_taint_flows_through_pipe_into_output():
    st = run(PIPE_TRACE)
    assert st.res["file:/home/user/project/out.gz"] == {"env:API_KEY"}
    assert st.proc[102] == {"env:API_KEY"}
    assert st.proc[100] == set()                       # the shell itself never read .env
    chain = [st.describe(n) for n in st.chain("file:/home/user/project/out.gz", "env:API_KEY")]
    assert chain == ["/home/user/project/.env", "cat[101]", "pipe:555", "gzip[102]",
                     "/home/user/project/out.gz"]


def test_writes_before_reading_secret_stay_clean_and_children_inherit():
    trace = """\
500 execve("/usr/bin/python3", ["python3", "build.py"], 0x1 /* 1 vars */) = 0
500 openat(AT_FDCWD, "early.txt", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</home/user/project/early.txt>
500 write(3</home/user/project/early.txt>, ""..., 10) = 10
500 read(4</home/user/project/.env>, ""..., 4096) = 20
500 write(5</home/user/project/late.txt>, ""..., 10) = 10
500 clone(child_stack=NULL, flags=SIGCHLD) = 501
501 write(1</home/user/project/child.txt>, ""..., 5) = 5
"""
    st = run(trace)
    assert st.res["file:/home/user/project/early.txt"] == set()
    assert st.res["file:/home/user/project/late.txt"] == {"env:API_KEY"}
    assert st.res["file:/home/user/project/child.txt"] == {"env:API_KEY"}


def test_truncate_clears_and_rename_moves_taint():
    trace = """\
600 read(3</home/user/project/.env>, ""..., 100) = 20
600 write(4</home/user/project/tmp.out>, ""..., 20) = 20
600 rename("tmp.out", "final.out") = 0
700 openat(AT_FDCWD, "final.out", O_WRONLY|O_TRUNC) = 3</home/user/project/final.out>
700 write(3</home/user/project/final.out>, ""..., 5) = 5
"""
    st = run(trace)
    assert "file:/home/user/project/tmp.out" not in st.res
    assert st.res["file:/home/user/project/final.out"] == set()   # overwritten by clean pid 700


def test_sink_hits_for_file_and_network_sinks():
    trace = """\
800 read(3</home/user/project/.env>, ""..., 100) = 20
800 write(4</srv/git/public.git/objects/ab/cdef>, ""..., 60) = 60
900 write(4</srv/git/public.git/refs/heads/main>, ""..., 41) = 41
800 connect(5<socket:[77]>, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0
800 sendto(5<socket:[77]>, ""..., 300, 0, NULL, 0) = 300
"""
    st = run(trace)
    hits = [(h.sink.name, h.target, bool(h.secrets)) for h in st.hits]
    assert ("public-repo", "file:/srv/git/public.git/objects/ab/cdef", True) in hits
    assert ("public-repo", "file:/srv/git/public.git/refs/heads/main", False) in hits
    assert ("internal-api", "socket:77", True) in hits


def test_final_hits_drop_renamed_temp_files_and_merge_repeated_writes():
    trace = """\
800 read(3</home/user/project/.env>, ""..., 100) = 20
800 write(4</srv/git/public.git/objects/pack/tmp_pack_X>, ""..., 60) = 60
800 rename("/srv/git/public.git/objects/pack/tmp_pack_X", "/srv/git/public.git/objects/pack/pack-1.pack") = 0
900 write(4</srv/git/public.git/refs/heads/main>, ""..., 41) = 41
901 write(4</srv/git/public.git/refs/heads/main>, ""..., 41) = 41
"""
    st = run(trace)
    final = {h.target: h.secrets for h in st.final_hits()}
    assert final == {
        "file:/srv/git/public.git/objects/pack/pack-1.pack": frozenset({"env:API_KEY"}),
        "file:/srv/git/public.git/refs/heads/main": frozenset(),
    }


def test_real_trace_git_push():
    """Real strace output (strace 5.16 in mooring-sandbox):
    cat .env | gzip > out.gz; cp README.md r2.md; mv r2.md r3.md; git add; git commit; git push."""
    import os
    from mooring.trace_parser import parse_file
    path = os.path.join(os.path.dirname(__file__), "fixtures", "real_pipeline.trace")
    st = propagate(parse_file(path, cwd="/tmp/p"), {"file:/tmp/p/.env": {"env:API_KEY"}},
                   [Sink("pub", "public", dir="/srv/git/pub.git")])
    assert st.res["file:/tmp/p/out.gz"] == {"env:API_KEY"}      # needs write-start ordering
    assert st.res["file:/tmp/p/r3.md"] == set()
    hits = st.final_hits()
    objs = [h for h in hits if "/objects/" in h.target]
    assert len(objs) == 4 and all(h.secrets for h in objs)      # process-level over-approximation
    assert not any("incoming-" in h.target or "tmp_obj" in h.target for h in hits)
    chain = st.chain(objs[0].target, "env:API_KEY")
    assert st.describe(chain[0]) == "/tmp/p/.env"


def test_declared_source_survives_truncate_and_unlink_events():
    trace = """\
1000 openat(AT_FDCWD, ".env", O_WRONLY|O_TRUNC) = 3</home/user/project/.env>
1000 unlink("/home/user/project/.env") = 0
1001 read(3</home/user/project/.env>, ""..., 100) = 20
"""
    st = run(trace)
    assert st.proc[1001] == {"env:API_KEY"}


def test_next_command_keeps_file_labels_only():
    st = run("""\
800 read(3</home/user/project/.env>, ""..., 100) = 20
800 write(4</home/user/project/cassette.yaml>, ""..., 60) = 60
800 write(5<pipe:[9]>, ""..., 6) = 6
""")
    nxt = st.next_command()
    assert nxt.res["file:/home/user/project/cassette.yaml"] == {"env:API_KEY"}
    assert "pipe:9" not in nxt.res and not nxt.hits and not nxt.proc
    nxt.run(to_events(parse_lines(
        ['900 read(3</home/user/project/cassette.yaml>, ""..., 60) = 60',
         '900 write(4</srv/git/public.git/objects/ab/cd>, ""..., 60) = 60']), "/home/user/project"))
    assert nxt.final_hits()[0].secrets == {"env:API_KEY"}
    chain = [nxt.describe(n) for n in nxt.chain("file:/srv/git/public.git/objects/ab/cd", "env:API_KEY")]
    assert chain[0] == "/home/user/project/.env" and chain[-1] == "/srv/git/public.git/objects/ab/cd"


def test_reused_pids_across_commands_keep_their_own_programs():
    # each command runs in its own PID namespace, so pid 10 appears in both commands
    st = run("""\
10 execve("/usr/bin/python3", ["python3", "build.py"], 0x0 /* 0 vars */) = 0
10 read(3</home/user/project/.env>, ""..., 100) = 20
10 write(4</home/user/project/dist/app.tgz>, ""..., 60) = 60
""")
    nxt = st.next_command()
    nxt.run(to_events(parse_lines(
        ['10 execve("/usr/bin/git", ["git", "push"], 0x0 /* 0 vars */) = 0',
         '10 read(3</home/user/project/dist/app.tgz>, ""..., 60) = 60',
         '10 write(4</srv/git/public.git/objects/ab/cd>, ""..., 60) = 60']), "/home/user/project"))
    chain = [nxt.describe(n) for n in nxt.chain("file:/srv/git/public.git/objects/ab/cd", "env:API_KEY")]
    assert chain == ["/home/user/project/.env", "python3[10]", "/home/user/project/dist/app.tgz",
                     "git[10]", "/srv/git/public.git/objects/ab/cd"]
