---
name: mesh
description: "Control-server mesh administration, Tailscale SSH, peer node discovery, and unified cross-node VFS."
version: 0.4.6
repo_scoped: false
---

# Headscale & Unified Mesh VFS

Control-server mesh administration, Tailscale SSH, peer node discovery, and unified cross-node Virtual File System (`vfs://<node>/<root>/<path>`).

## When to Use

Use the `mesh` Present plugin (`present mesh`) instead of ad-hoc scripts or raw commands whenever working on Headscale topology, cross-machine execution, or cross-node VFS file/SSSS document operations.

## Commands

```bash
present mesh --help
present mesh status  # Inspect live mesh state
present mesh probe  # Verify control server API authentication (exits 1 when unverified)
present mesh view <machines|control|access|files|flows|placement|boundary|join> --json  # Read independent owner observations for mesh screens
present mesh vfs <status|roots|list|stat|read|write|append|remove|copy|sync|docs|audit> [--json]  # Unified VFS across local roots and mesh peers
present mesh file put <node> <source> <destination> [--mode 600]  # Atomic SHA-256-verified file transfer (auto-chunks wire payloads > 512 KiB up to 32 MiB raw)
present mesh capabilities --json  # Fresh bounded CPU/RAM/home-volume/load/runtime evidence
present mesh placement --constraints-json '{"tools":["ffmpeg"],"minDiskGiB":8}' --json  # Advisory only; Project Manager owns admission
present mesh nodes [--json]  # List mesh nodes and how to reach each one
present mesh doctor [--json] [--resources]  # Probe reachability and compute capabilities across all nodes
present mesh ssh <node> [cmd]  # Interactive terminal session on a node
present mesh exec <node> [--timeout <s>] <cmd>  # Scripted command: 60 s by default, up to 590 s
present mesh job <node> <id> [--wait <s>] [--tail <n>] [--remove] [--json]  # Read a detached job started with exec --detach
present mesh access <node> [--user <u>] [--port <n>] [--host <h>] [--identity <path>] [--title <label>] [--sync-hostname]  # Inspect or record node login and SSSS entity metadata
present mesh access discover [node]  # Verify and record a working login for enrolled nodes
present mesh access verify [--all-pairs] [--json]  # Prove execution across configured peers
present mesh ping [node] [--json]  # Measure round-trip path latency
present mesh leader [--json]  # Read the elected leader and its server port
present mesh leader-pin <ip> [--port <n>] [--json]  # Change the pinned leader address and optional server port
present mesh enroll [--status|--server <url>|--force]  # Check or enroll this node on the control server
present mesh preauthkey [--reusable] [--ephemeral]  # Issue a secret enrollment key to an interactive terminal
present mesh policy <get|set --file <path>|init-ssh [--allow-root] [--dry-run]>  # Inspect or update mesh ACL/SSH policy
present mesh token <status|set --stdin [--url <https-url>]>  # Manage mesh authentication token in Auth
present mesh token-status [--json]  # Check mesh token presence without printing secrets
present mesh presence [--json]  # Inspect host activity only, not operator identity
present mesh operator-presence --json  # Request-scoped paired-client receipt; CLI identity unknown, no routing
present mesh dispatch --json-body <JSON>  # Dispatch an authorized payload to an active mesh device
present mesh server <init|update|console|status>  # Provision, update, and inspect your Headscale control server
present mesh grants <list|add|remove>  # Manage which enrolled machines may read which secret keys
```

## Unified Cross-Node VFS (`present mesh vfs`)

`present mesh vfs` unifies local workspace roots (`FileSystemVfs`) and enrolled mesh peers (`MeshVfs`) behind `vfs://<node>/<root>/<path>` URIs with SHA-256 version preconditions (`--version`, `--if-absent`, `--if-present`), hash-verified cross-node `copy` and `sync`, SSSS Markdown frontmatter queries (`docs`), and workspace VFS adoption audits (`audit`). Standalone applications can vendor the host-free pure-Node brick from `capability/index.mjs` (`createVfs`, `UnifiedVfs`, `MeshVfs`, `FileSystemVfs`, `MemoryVfs`, `listVfsDocumentsAsync`).

## Private media metadata inventory

Use `present mesh media-roots --json` to discover explicitly enrolled local roots and fresh availability. An operator on the local terminal may enroll or revoke one exact root with `present mesh media-root-enroll --path <directory> --label <name> --kinds audio,video,image` and `present mesh media-root-revoke --root-id <id>`. The prompt requires explicit confirmation; SSH and noninteractive enrollment fail closed. Root enrollment does not grant playback.

`present mesh media-browse --root-id <id> --limit 50 [--cursor <token>] --json` reports metadata only, for the enrolled local mount. Keep signed cursors server-side; do not expose them in public/browser output. Continue until exhausted; stale cursors require a fresh scan. Images, audio and video are classified by extension only. No media bytes, paths, transfers, thumbnails or playback routes are provided. An authorized peer may run the read-only CLI via Mesh exec using validated root IDs. Never automatically enroll an entire drive, shared root, system folder, backup, credential folder, email directory, library package or symlink. Report unavailable devices/root mounts honestly.

## Media enrollment receipt prototype

Unregistered plan-only core prototype binds exact eligible root, mount identity, node, allowed types and short-lived digest to a bounded owner approval batch. It has no enrollment method, signer, route or state writes. Future trusted Auth owner step-up and atomic one-use canonical SSSS receipt consumption are required before any mutation; existing device presence is not authorization. Continue using explicit local-terminal enrollment only.

## Automatic media-root discovery (candidate)

`present mesh media-root-discover --json` proposes exact recognized local media folders, including audio, images and video on eligible mounted local Storage volumes. The owner node verifies its own fresh Storage observation; protected backup/system/remote/transient/installer mounts, packages, symlinks, mail, credentials, repositories and shared data are excluded. Discovery is bounded to immediate directory names, no media bytes and no enrollment. A complete plan uses the existing exact-root Auth/SSSS review prototype; the candidate does not mount that approval path. No arbitrary directory argument or broad disk enrollment. Unclassified non-APFS macOS mounts require positive Storage classification; unknown nested folders require separately verified exact scope.

The enrolled metadata cursor remains root-bound and detects directory revisions. Each page provides an opaque root revision and item version (stat identity, not a content hash). Owner catalog should upsert unchanged IDs, refresh changed versions, retain offline observations as unavailable, and remove stale entries only after a complete scan; revocation purges scope. The host-only selected-item lease prototype checks explicit separate playback consent, current grant, source identity and one short range. No actual byte route, copy, export, public URL or playback. Native protected fd confinement and per-range authorization/revocation are required before transport activation. Photos packages remain excluded; PhotoKit OS authorization and visible owner consent are necessary for library metadata and selected assets.

## One local owner media batch

`present mesh media-root-enroll-batch` is an interactive local Mac owner Terminal command. It rejects noninteractive, remote SSH, detached multiplexer and non-owner/unsupported console sessions before registry access. It generates the current exact discovery plan internally, omits only exactly unchanged authorized roots, displays each new folder, allowed kinds, mount device/inode and full plan digest/expiry, and requires the human to type the exact ENROLL digest challenge. No path, plan-file, yes, approval flag or unattended path. Native SSSS CAS writes all roots plus the one-use plan digest receipt in one state operation. Revocation/concurrent changes, duplicate overlap, stale plan or changed path/mount deny the batch; never retry a conflict without new discovery and human confirmation. Scope is metadata only; no playback, upload, import or byte transport. This is distinct from future Auth-signed remote multi-node approval.

The native Apple Photos app may be observed through Image Generator's existing `photos status` (app availability, not read authorization). Its AppleEvents list is on-demand and capped after enumeration, not a qualified automatic Photos catalog. Do not trigger it unattended; use a native PhotoKit read authorization and change-observer connector for automatic authorized library metadata, never scrape the package.

## Separate recursive owner volume media-only scope

`present mesh media-volume-discover --json` proposes the actual owner home on the internal data volume and eligible mounted local data volumes using current Storage mount/protection metadata and exact root stat. Discovery never lists folders or scans files. `present mesh media-volume-enroll-batch` is local native Mac owner Terminal only, with one human confirmation of every exact volume/path, kinds, exclusions, mount identity, digest and expiry, then one canonical SSSS CAS. No unattended enrollment, path/plan argument or generic VFS permission. This is independent of named dedicated media roots. Other users/system areas and backup/Time Machine volumes are excluded; music-only Storage volumes remain audio only.

`present mesh media-volume-roots --json` lists approved opaque scopes and availability. `present mesh media-volume-browse --scope-id <id> --limit 500 [--cursor <token>] --json` recursively examines only directory metadata and recognized regular media-extension file stats within an exact enrolled mount. Hidden internals, system, backup, mail, credentials/Auth stores, Photos and app/project packages, build/cache dirs, shared/private roots, symlinks, nested mounts and hardlinks are excluded. MIME is extension hint only, never content sniff; file bytes zero. Cursor is encrypted and bound to current scope revision and active directory stamps. Up to 500 items, 1000 visited entries, 12 directory listings and bounded page time, depth and directory size. Unreadable/oversized/deep scopes report incomplete coverage; do not delete stale catalog entries unless a complete scan finishes. Revoked scope is rechecked before and after each CLI page; no path or byte output. Revoke with local owner `media-volume-revoke`. Selected-file version revalidation is host-only metadata; separate Auth playback lease + protected descriptor-based range transport still required.

Spotlight can accelerate a future specifically authorized and indexed scope, but do not query or enable indexing before owner consent. Default current implementation is bounded walker, also works for unindexed eligible volumes. PhotoKit is separate; never crawl Photos library package.

## Scoped native Home

The `network` Home explicitly opts into the authenticated scoped host. In that host only passive topology/status, node inventory, Auth credential presence, leader, presence and operator-presence receipts are rendered. Reads wait for verified ready scope; changed/unavailable scope clears prior observations and discards late results. It deliberately offers no control writes, credentials, cross-owner screen view, arbitrary VFS path reads or peer handoff links. Full local dashboard and CLI remain the owners of those capabilities. Private media inventory CLI returns owner metadata and is terminal-only; native generic browser reads are not an authorized interface.

## Access between machines & WAN probe timeouts

By default, an agent on any enrolled machine reaches every other enrolled machine through Present auth and mesh. Access narrows only where the operator has set an explicit limit, and a limit must hold the same way through the CLI, the API and dispatch. `present mesh access verify --all-pairs` proves execution from each configured machine to every other.

Use at least a 10-second timeout for WAN overlay peer probes and secret-sync checks so transient sub-3-second tunnel latency never misreports a reachable host as offline, and ensure any host daemon service reading encrypted `secrets.enc` receives its configured keychain/Auth secret key. Monitor every active runtime mesh node under the same health checks and verify uniform Metaharness routing policy across active runtime nodes, treating inter-node policy drift as a defect to fix.

Mesh node records live in the machine's global brain by default (`system/mesh-nodes/<slug>.md`). Every node document carries `type: mesh_node`, `title`, `description`, `timestamp`, and `hostname`, validated against `registry/extensions/mesh.json`.

## Terminal sessions and detached jobs

`ssh` is declared `interactive`. Run from a terminal, Present attaches it with no runner timeout; use `exec` for scripted work (60 s default, `--timeout 1..590` placed before the command). Long commands run as detached jobs via `present mesh exec <node> --detach <cmd>` and report status/exit codes via `present mesh job <node> <id> --wait 300` (exit 75 while running).

## Owned Raw Commands

This plugin owns: `ssh\s`, `scp\s`, `tailscale\s+(status|ping)\b`.
