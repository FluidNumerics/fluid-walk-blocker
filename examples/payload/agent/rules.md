# Filesystem walks on Example HPC login node

This session runs the walk-blocker agent hook (ADR-0036). Some filesystems
here are expensive to walk: an unbounded `find`, `grep -r`, `rg`, `du` or
`tree` over one enumerates every inode below its root and slows the
filesystem for every other user. The hook refuses such a call before it
runs, with the same rule table the login node's PATH guard applies.

Expensive by type: `lustre`, `wekafs`, `beegfs`, `gpfs`, `ceph`, `nfs4`,
`nfs`, `cifs`, `smb3`, `glusterfs`, `panfs`, `fuse.*`, `9p`, `sshfs`,
`s3fs`, `daos`. Listed in this site's configuration:

- `/home`: expensive, bounded walks to depth 4
- `/opt/site-tools`: cheap, never refused

A walk is allowed when it is bounded to a depth of 2 or less (more where a
mount above allows it), when it stays on the filesystem it starts from, or
when its root sits at least 2 directory components below the mount point. A
walk from such a root may run at most 900 seconds on the login node; a
longer walk belongs in `walk-job`.

`ssh HOST CMD` to `login.example.org`, `example-login` has its remote half
judged against the mounts listed above.

When a walk is refused:

- Scope it: start from the directory you need, not from a mount point or
  `/`.
- Bound it: give the tool its depth flag, for example `find PATH -maxdepth
  2` or `rg --max-depth 2`.
- Run it off the login node: `walk-job -- find ...` submits the walk to the
  `datamover` partition under a limit the scheduler enforces (`walk-job
  -h`).

Never set `WALK_BLOCKER_UNSCOPED` yourself and never call a tool by its
absolute path to get past a refusal. The hook is advisory; going around it
moves the cost onto everyone else on the node. If a walk is genuinely
needed, ask the user: only the user may set `WALK_BLOCKER_UNSCOPED=1`, and
then the hook asks them.

The guide on the node:
`/usr/local/lib/walk-blocker/docs/what-to-run-instead.md`

Documentation: <https://docs.example.org/hpc/walk-blocker>

Contact: hpc-help@example.org

walk-blocker 0.4.0
