---
name: walk-blocker
description: "What to run instead of an unbounded filesystem walk on Example HPC login node. Use when a find, grep -r, rg, du or tree call was refused by the walk-blocker hook, or before searching a large shared filesystem."
---

# Walking a filesystem on Example HPC login node

The walk-blocker hook refused, or would refuse, a walk that has no bound on
an expensive filesystem. Pick the first of these that answers the question.

1. **Narrow the root.** Start from the directory the answer is in. A root at
   least 2 components below the mount point is scoped work and is never
   refused, but it is held to 900 seconds: the reaper names a longer walk,
   which belongs in `walk-job`.
2. **Bound the depth.** `find PATH -maxdepth 2 ...`, `rg --max-depth 2
   PATTERN PATH`, `du -d 2 PATH`, `tree -L 2 PATH`. Some mounts allow more;
   see the list below.
3. **Stay on one filesystem.** `find / -xdev`, `rg --one-file-system` and
   `du -x` never cross onto the expensive mount below their root.
4. **Ask a tool that already knows.** For Slurm job output, `sacct -j ID -o
   JobID,StdOut,StdErr,WorkDir` or `scontrol show job ID` names the files
   without searching for them.
5. **Run it as a job.** `walk-job -- find PATH ...` submits the walk to the
   `datamover` partition with a default limit of 1:00:00 and 8G, off the
   login node (`walk-job -h`).

The mounts this site lists, and what each allows:

- `/home`: expensive, bounded walks to depth 4
- `/opt/site-tools`: cheap, never refused

Never set `WALK_BLOCKER_UNSCOPED`, call a tool by its absolute path, or wrap
it to hide it from the hook. If none of the above answers the question, stop
and ask the user.

The node's own page, with every mount and what each allows:
`/usr/local/lib/walk-blocker/docs/what-to-run-instead.md`
