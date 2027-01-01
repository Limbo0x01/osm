---
name: container-escape
description: "Container escape from Docker, Podman or containerd to the host. Use when you have a shell inside a container and want to know if it is privileged or has docker.sock, host mounts or an old runc, or a Docker API (2375) is open."
metadata:
  user-invocable: "true"
  credit: "written for osm"
---

# From a container to its host

First a setting opens the way, then a bug of the runtime, last the kernel. This is about the host. Service account tokens, kubelet, etcd and
rights in the cluster: kubernetes. Root on the host's own system: linux-privesc.

From outside
- Docker API without TLS: curl -s http://HOST:2375/version   An answer means whoever reaches it owns the host. Port 2376 asks for a
  certificate. Registries (5000): curl -s http://HOST:5000/v2/_catalog

Inside: what holds you?
1. cat /proc/self/uid_map   "0 0 4294967295" = root here is root on the host. Other numbers = a user namespace: most ways below are worth
   little.
2. grep -E 'CapEff|NoNewPrivs|Seccomp' /proc/self/status ; cat /proc/self/attr/current
   CapEff 00000000a80425fb is Docker's normal set. All bits set (000001ffffffffff on new kernels) = privileged. Seccomp 0 = no filter.
   Another value: capsh --decode=VALUE (works on any machine).
3. What of the host is in here?
   ls -l /var/run/docker.sock /run/podman/podman.sock /run/containerd/containerd.sock 2>/dev/null
   cat /proc/self/mountinfo   (host folders; hosts, hostname and resolv.conf are always there)
   ls /dev   (sda, nvme = host disks) ; ps aux   (the host's processes?) ; ls /proc/1/root/

What it gives
- docker.sock you can write to = root on the host. Read only: curl -s --unix-socket /var/run/docker.sock http://localhost/version
  A mount marked "ro" does not protect it. containerd's socket does not speak HTTP: ctr or crictl.
- Privileged = the host's disks and kernel. The release_agent trick needs cgroup v1 (on v2, /proc/1/cgroup shows only 0::/).
- cap_sys_module loads a kernel module. cap_sys_admin mounts, if AppArmor and seccomp let it. cap_sys_ptrace needs the host's
  processes too. cap_dac_read_search reads host files.
- A host folder you can write, with something in it that root runs there = root on the host.
- The host's network alone is no escape, but its localhost services and the cloud's metadata are near: cloud-misconfiguration.

Versions (ask the user for runc --version; it can't be seen from inside)
- runc CVE-2025-31133, CVE-2025-52565, CVE-2025-52881: fixed in 1.2.8, 1.3.3, 1.4.0-rc.3. CVE-2024-21626: fixed in 1.1.12.
  They need a say in how a container is built or started.
- NVIDIA Container Toolkit: CVE-2024-0132 up to 1.16.1, CVE-2025-23266 up to 1.17.7, with an image of your own.
- The kernel is shared: see CVE-2026-31431 in linux-privesc. Docker's present default seccomp profile does not allow the sockets it needs.

Ask first: starting a container to prove a socket. Use an image that is there, mount one file read only, and remove it:
  docker run --rm --entrypoint cat -v /etc/hostname:/h:ro IMAGE /h
Never: mount a disk of the host that is in use, write to release_agent or core_pattern, an exploit for runc or the kernel on a shared host
(CVE-2019-5736 overwrites runc), a cron job on the host.

Proof: the host's hostname next to the container's, or the version answer of the Docker API. Not /etc/shadow, no other customers' containers.

Do not report: root in a container, a missing seccomp profile or an old runc, each alone. gVisor and Kata show a kernel that is not the host's.
In a CTF the socket may be there on purpose.

Seen by defenders / fix
- Falco or auditd: mount, setns or a module load from a container, use of docker.sock, a new privileged container (docker events).
- No --privileged, --cap-drop ALL, no-new-privileges, default seccomp and AppArmor, rootless or userns-remap, no socket mounts, TLS on
  the API, update runtime and kernel.

## Also: an open registry or Docker API, read only
- /v2/_catalog, then /v2/REPO/tags/list, /v2/REPO/manifests/TAG (Accept: application/vnd.docker.distribution.manifest.v2+json), /v2/REPO/blobs/DIGEST of the config: Env and the
  build commands. A file deleted in a later layer is still in the earlier one.
- Docker API: GET /containers/ID/json and /images/ID/history need no new container.
