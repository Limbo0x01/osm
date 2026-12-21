# Learned lessons

osm writes these itself. After a flag passes the proof check, or a `/writeup` finishes, it asks
`save how this was found as a lesson?`. On `y`:

1. The run's record is masked: hosts become `HOST`, IPs become `IP`, and tokens, cookies, keys and flag contents
   are hidden.
2. One model call turns the record into a lesson with four parts: Signs, Steps, Dead ends, Proof.
3. If a lesson of the same kind already exists, the new run is merged into it rather than saved twice.
4. It's saved as `~/.osm/lessons/<kind>/SKILL.md`. The next run sees its name and loads it when the signs match.

The two here came from local practice targets. `setup.sh` copies them to `~/.osm/lessons` so a new install
starts with them. `/lessons` lists yours, and `/lessons forget <name>` deletes a wrong one. To share one of
yours, copy its folder here and remove the `source:` line, which holds a path on your machine.

More: [`../docs/lessons.md`](../docs/lessons.md), which covers when a lesson is offered, the merge, and the
measured effect.
