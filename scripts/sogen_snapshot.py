"""Make a clean source tree of Sogen at one commit, from a checkout, to build
the Sogen backend against.

    python scripts/sogen_snapshot.py --git <checkout> --out <dir> [--commit <sha>]

The commit defaults to the one msbuild/sogen.pin names. The tree is the
commit's files (git archive) plus every submodule at the commit the tree
records for it, nested ones included (mbedtls's framework, which configuring
needs), taken from the checkout's own submodule repositories. Nothing is
fetched, and nothing in the checkout is written: it can be one someone is
working in, which is the point (CLAUDE.md: never build in such a checkout).

A submodule commit the checkout does not have stops the snapshot with the
path and commit; fetching it into the checkout is for whoever owns it.
Symbolic links are skipped (zstd's tests have some; Windows cannot make them
without privileges, and the build does not use them).

Put the snapshot somewhere durable, not under %TEMP%: a cleanup there emptied
the 0908dc17 snapshot and its build in 2026-12.
"""
import argparse
import io
import pathlib
import subprocess
import sys
import tarfile

REPO = pathlib.Path(__file__).resolve().parent.parent


def pinned_commit():
    for line in (REPO / "msbuild" / "sogen.pin").read_text().splitlines():
        line = line.strip()
        if line.startswith("commit="):
            return line.split("=", 1)[1].strip()
    sys.exit("msbuild/sogen.pin names no commit")


def git(repo, *args):
    r = subprocess.run(["git", "-C", str(repo)] + list(args), capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("git %s in %s: %s" % (" ".join(args), repo,
                                                 r.stderr.decode(errors="replace").strip()))
    return r.stdout


def gitlinks(repo, commit):
    """The submodules the tree at 'commit' records: (path, commit)."""
    out = []
    for line in git(repo, "ls-tree", "-r", commit).decode().splitlines():
        meta, path = line.split("\t", 1)
        mode, kind, sha = meta.split()
        if kind == "commit":
            out.append((path, sha))
    return out


def extract(repo, commit, dest, skipped):
    data = git(repo, "archive", "--format=tar", commit)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar:
            if m.issym() or m.islnk():
                skipped.append(str(dest / m.name))
                continue
            tar.extract(m, dest, filter="data")


def snapshot(repo, commit, dest, skipped, depth=0):
    print("%s%s @ %s" % ("  " * depth, repo, commit[:12]))
    extract(repo, commit, dest, skipped)
    for path, sha in gitlinks(repo, commit):
        sub = repo / path
        if not (sub / ".git").exists():
            raise RuntimeError("the submodule %s is not checked out in %s" % (path, repo))
        try:
            git(sub, "cat-file", "-e", sha + "^{commit}")
        except RuntimeError:
            raise RuntimeError("%s does not have commit %s; fetch it there first" % (sub, sha))
        snapshot(sub, sha, dest / path, skipped, depth + 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--git", required=True, help="a Sogen checkout with its submodules")
    ap.add_argument("--out", required=True, help="the snapshot folder (must not exist)")
    ap.add_argument("--commit", default=None, help="default: msbuild/sogen.pin")
    a = ap.parse_args()
    repo = pathlib.Path(a.git).resolve()
    dest = pathlib.Path(a.out).resolve()
    if dest.exists():
        sys.exit("%s exists; give a new folder" % dest)
    commit = git(repo, "rev-parse", (a.commit or pinned_commit()) + "^{commit}").decode().strip()
    dest.mkdir(parents=True)
    skipped = []
    try:
        snapshot(repo, commit, dest, skipped)
    except RuntimeError as e:
        sys.exit("snapshot failed: %s" % e)
    print("wrote %s (Sogen %s); %d symbolic link(s) skipped" % (dest, commit[:12], len(skipped)))


if __name__ == "__main__":
    main()
