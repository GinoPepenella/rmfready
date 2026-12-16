# Container awareness

Systems → Inventory → **Containers** (5.7) shows, for one ATO, which hosts hold a container engine (Podman or
Docker), the images on them, the containers made of those images, and what an image scanner (Trivy or Grype) found
in each image. Every role may read it. **Container findings are not part of the score.**

Three sources, kept apart because they are three kinds of evidence:

| Source | What it gives |
|---|---|
| A host scan (Scans) | engines, images, containers, how each container is set up |
| A Nessus scan | that Docker or Podman is installed, and the host's findings about the engine; the findings stay ordinary findings |
| A Trivy or Grype report | what is inside an image: packages and their vulnerabilities |

## The host scan

A scan of a Linux host with **Read security settings** switched on also lists its containers: there is no other
switch, and no change to a scan's settings. It is done in the same SSH login and the same `sh` line as the rest of
the scan.

### Exactly what runs on the host

Listing and inspect commands only, each with JSON output, each under `timeout 40` where `timeout` exists:

```
command -v podman docker
podman --version            docker --version
ps -eo user:32=,comm=       (which users run conmon, dockerd, containerd, crio)
getent passwd               (as root: whose home holds a rootless Podman store)
docker version --format {{.Server.Version}}
<engine> images -q --no-trunc
<engine> image inspect --format "[{{json .ID}},{{json .RepoTags}},{{json .RepoDigests}},{{json .Created}},{{json .Size}},{{json .Os}},{{json .Architecture}},{{json .Config.Labels}}]" <ids>
<engine> ps -aq --no-trunc
<engine> container inspect --format "[{{json .ID}},{{json .Name}},{{json .Image}},{{json .Config.Image}},{{json .Config.User}},{{json .State.Status}},{{json .State.StartedAt}},{{json .Created}},{{json .HostConfig.Privileged}},{{json .HostConfig.NetworkMode}},{{json .HostConfig.PidMode}},{{json .HostConfig.RestartPolicy.Name}},{{json .HostConfig.PortBindings}},{{json .HostConfig.ReadonlyRootfs}},{{json .HostConfig.CapAdd}},{{json .Mounts}}]" <ids>
grep graphroot /etc/containers/storage.conf /usr/share/containers/storage.conf
cat ~/.local/share/containers/storage/*-images/images.json  *-containers/containers.json   (rootless stores)
```

(Where an older engine rejects the long template, the short one, the first four or six fields, is asked instead.)

Never: `pull`, `run`, `exec`, `start`, `stop`, `kill`, `rm`, `rmi`, `save`, `load`, `export`, `commit`, `build`,
`tag`, `push`, `mount`, `prune`, `system`, `create`, `cp`, `update`, `login`. A test reads every line the scan can
send and fails on any of them.

* **As root** (a credential that uses sudo, or the account is root): Podman's own store (only where it exists:
  Podman is not run where it would create one), Docker's daemon, and the index files of every user's rootless
  Podman store.
* **As the account**: Docker's daemon where the account may ask it (the docker group), and the account's own
  rootless store, from its index files. **Podman is never run as a user other than root**: it would create that
  user's store. `podman --version` is the one exception; it touches no store.
* A rootless store read from its index files names the images and the containers; it says nothing of whether a
  container runs or how it is set up. The page says so.
* What could not be read is said, host by host, with why ("Not read"): Docker refused (the account is not in the
  docker group), root's Podman store not read without sudo, a store whose index could not be read, containers run
  by containerd without Docker or by CRI-O (Kubernetes), output that was not JSON. Nothing is guessed.
* Docker has one store, whoever asks it: images listed by the account and by root are the same images, kept once.
* Listing does make an engine touch its own lock and runtime files under `/run`, as any `podman ps` does; the first
  Podman command after a boot refreshes its state there. Nothing of an image or a container changes.
* **Windows**: not read. A Windows host is read over SMB from its registry, where nothing runs; Nessus plugin 117359
  marks Docker for Windows.

The next scan of a host replaces what the last one read. A scan whose host printed nothing of containers (an older
script, a shell that could not run it) leaves the last reading alone. Like the rest of a host scan, the reading is in
no undo group.

### What is worth a look

On a container: runs privileged; the engine's socket is mounted into it; shares the host's network; shares the
host's processes; runs as root; a system folder of the host is mounted writable; capabilities added that reach the
host. Each with its "To fix". On an image: no report; report older than 30 days; a fix available for a critical or
high finding; tagged `latest` or untagged; not used by any container; its operating system past end of life.

## Nessus

Verified on Tenable's plugin pages (tenable.com/plugins/nessus/&lt;id&gt;) on 8 December 2026:

| Plugin | Name | Severity |
|---|---|---|
| 93561 | Docker Service Detection | Info (local check) |
| 159488 | Docker Installed (Linux) | Info |
| 233359 | Podman Installed (Linux) | Info (published 26 March 2025) |
| 117359 | Docker for Windows Installed | Info |
| 111529 | Docker Container Number of Changed Files | Info |
| 106050 | Docker Container File Change Detection | Info; runs only with a licensed Container Security account |
| 124029 | Docker Remote API Detection | Critical (remote); also kept as an ordinary finding |

The import drops informational plugins; these are kept first, as a mark on the host (`NessusSighting`), so a host
that holds an engine is known even when no host scan has read it ("Known from Nessus only", with its "To fix: scan
it"). An informational plugin of another number whose name says Docker, Podman, containerd or CRI-O is installed or
detected is kept by its name. A later credentialed scan that no longer reports an engine clears the mark; an export
(CSV) or a scan without credentials only adds. The marks are undone with the scan.

The host's open findings about the engine itself (plugins whose name names docker, podman, containerd, runc, crun,
buildah, skopeo, cri-o, conmon or moby) are shown beside its containers on the asset page. They are ordinary
findings and count as they always did.

What Nessus does not give: what is inside an image. Tenable excludes the folders of image layers
(`/var/lib/docker`, `/var/lib/containers/storage`, containerd's and CRI-O's) from vulnerability scanning by default;
scanning images is what its separate Container Security product does. Hence the reports below.

## Trivy and Grype reports

Imported like any other evidence (Evidence → Import, or a folder or archive that holds them), recognised by their
content:

* **Trivy**: `trivy image --format json -o report.json <image>`. Only `ArtifactType: container_image` is taken.
* **Grype**: `grype <image> -o json > report.json`. Only `source.type: image` is taken. Negligible counts as low.

Each finding keeps its id (and the other ids it goes by: a GHSA's CVE, a vendor's advisory), severity, package,
installed and fixed version, title, link, and whether the report says it is known exploited (Grype). The same file
twice is skipped; a newer report of the same image is kept beside the older one and the newest is shown.

A report is tied to an image **by digest** (a manifest digest the host holds), **then by image id**, **then by
name:tag** (Docker Hub's prefixes and `localhost/` dropped, `:latest` where no tag is given), and the page says
which. A report that names its image by id or digest is never tied by name to another build of the same tag. A report
of an image no host of the ATO holds is kept and listed as such.

The image page gives the exact command for an image without a report, with `repository@digest` where a host knows
the digest, so the scanner reads that very build. Run it where the image is, or where it may be pulled from the
registry: RMF Ready does not pull images. With the scan's option **Trivy** (below), it runs Trivy itself on what a host
scan finds.

The reports are in the undo group "container image reports", and under Administration → Storage and retention a
report that a newer report of the same image replaced can be removed after a period ("Replaced container image
reports"); the newest report of every image is never removed.

## Trivy, run by a scan (5.7)

A scan has the option **Trivy scan of container images** (in General, under the schedule). It needs the security
settings read (they are what lists a host's images), Trivy in the application's image and its database on this server;
the form says which is missing.

**What happens on the host.** After the host's own reading, one more login (with the same credential, reaching root
the way the scan's own reading does, and only where that reading reached root) runs `find`, `tar` and `base64` over
the folders of each image's layers in the engine's store. Only the files that say what is installed are read: the
os-release, the rpm, dpkg and apk databases, Red Hat's content manifests, and the metadata of Python, Node.js, Ruby,
PHP, .NET and conda packages. Nothing is pulled, saved, exported, mounted, started or written on the host, no engine
command is run, and the layer folders are taken only when they are plain paths the host scan read from the engine
(`podman image inspect` or `docker image inspect`: the overlay folders), or from the index of a rootless store. A
password sudo or su refused on the host is not sent there again. Up to four images go in one login.

**What happens here.** The layers are laid one over another as overlay lays them (a deletion in an upper layer takes
the file out), in a temporary folder, and `trivy rootfs` runs on it offline: `--offline-scan --skip-db-update
--skip-java-db-update --disable-telemetry --skip-version-check`. Its report is imported as a Trivy report of that
image, marked *run here*, and the folder is removed. An image is looked into again only when the database is newer
than its last report here, or that report is more than a day old.

**What it does not see.** Java archives and compiled Go and Rust programs (what they hold is inside the files, which
are not read); Docker's containerd image store and storage drivers other than overlay; a host where the scan did not
reach root, but for the images of the account's own store.

**The database** is kept in the data volume (`DATA_DIR/trivy`, about 2 GB) and shown on the Containers page, in the
card *Trivy*. An administrator brings it up to date there: **Update** downloads it from Trivy's registry
(`mirror.gcr.io`, then `ghcr.io`) or from a mirror named in the box, in the background; **Upload** takes the
`db.tar.gz` that `oras pull ghcr.io/aquasecurity/trivy-db:2` gives on a connected machine, for an enclave without the
internet. Only `trivy.db` and `metadata.json` are taken from the archive, and a file that is not one leaves the
database as it was. Backups do not include it (it is downloaded again).

**Trivy itself** (0.77.0) is part of the application's image.

## Pages

* **Containers** (Systems → Inventory): tiles, then by host, Nessus-only hosts, by image, settings worth a look,
  what was not read, and reports of an image no host holds. Filters: engine, what is worth a look, and a search over
  hosts, images, containers and image ids. CSV: one row per image per host.
* **An image**: what it is, its report, where it is (hosts, stores, containers with their settings), the findings
  (severity, with a fix only, search; CSV), older reports.
* **A report**: the report as imported, and which hosts hold its image.
* **The asset page**: a "Containers" section with the engines, the Nessus marks, the engine findings, its images
  with their reports, and its containers' settings.
* **A scan's result**: one line, how many hosts' containers were read, or why not.

## Limits

* Trivy on Java archives and Go and Rust programs inside an image (see *Trivy, run by a scan*): import a report of
  `trivy image` run where the image is for those.
* Containers run by containerd without Docker, or by CRI-O (Kubernetes): said, not read.
* Docker on Windows: marked by Nessus only.
