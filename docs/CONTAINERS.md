# Containers on the hosts

*Systems → Containers* lists, for the program chosen in the top bar, which Linux hosts run Podman or Docker and the
**names** of the containers on them. Nothing inside a container or an image is looked at, and nothing here is part of
the score. Every role may read it. (How RMF Ready itself runs in containers is in [DESIGN.md](DESIGN.md).)

Two sources:

| Source | What it gives |
|---|---|
| A host scan of a Linux host with *Read security settings* on ([COLLECT.md](COLLECT.md)) | the engines and their versions, the container names, whose they are, and what could not be read |
| A Nessus scan | that Docker or Podman is installed on a host, even where no host scan has read it |

## What the host scan runs

It is part of the scan's one SSH login and one `sh` line; each command runs under `timeout 40` where the host has
`timeout`:

```
command -v podman docker;  podman --version;  docker --version
ps -eo user:32=,comm=                              which accounts run conmon, dockerd, containerd or crio
podman ps -a --format "{{.Names}}"                 as root, only where root's Podman store already exists
docker ps -q;  docker ps -a --format "{{.Names}}"  where Docker answers the account (root, or the docker group)
head -c 2000000 ~/.local/share/containers/storage/*-containers/containers.json
                                                   a person's own (rootless) Podman list; only the names are kept
```

* Nothing is started, stopped, pulled, inspected or written. Podman is never run where root has no store, so a host
  that never used it is not made to create one.
* As root (a credential that reaches root, see [COLLECT.md](COLLECT.md)), each person's rootless list is read as
  that person (`setpriv`; a host without `setpriv` is not asked for them), never by root, so a link planted in it
  cannot make root read another file.
* At most 5,000 names are kept per host. Names that are not valid container names are dropped.
* What could not be read is said on the host's row: root's Podman list without a credential that reaches root,
  Docker that did not answer, another account's running containers, and containerd or CRI-O (Kubernetes), which are
  named and not read.
* Windows hosts are not read for containers.

The next scan of a host replaces what the last one read. A scan whose host printed nothing about containers leaves
the last reading in place.

## What Nessus says

Informational plugins are otherwise left out of an import; these are kept as a mark that the host has an engine
("Seen by Nessus. Its containers have not been read: scan the host."):

| Plugin | Name |
|---|---|
| 93561 | Docker Service Detection |
| 159488 | Docker Installed (Linux) |
| 117359 | Docker for Windows Installed |
| 111529 | Docker Container Number of Changed Files |
| 106050 | Docker Container File Change Detection |
| 124029 | Docker Remote API Detection (Critical: also kept as an ordinary finding) |
| 233359 | Podman Installed (Linux) |

An informational plugin of another number whose name says Docker, Podman, containerd or CRI-O is installed or
detected is kept the same way. A later credentialed `.nessus` scan that no longer reports an engine clears the mark; a
CSV export or a scan without credentials only adds. Undoing the import undoes the marks.

## Where it shows

* *Systems → Containers*: one row per host (host, containers, engine, when read), a search over host and container
  names, and a CSV (host, address, container, engine, owner, read on).
* A system's own page: a *Containers* section with the same.
* Advanced search ([SEARCH.md](SEARCH.md)): the kind *Containers*, by container name and host.
