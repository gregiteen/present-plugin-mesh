---
type: ui-chunk:chunk
title: Unified Mesh VFS files and SSSS documents
description: Browse, read, write, copy, sync, and query SHA-256 versioned files and SSSS documents across local roots and enrolled mesh peers.
timestamp: "2026-12-30T20:55:00Z"
plugin: mesh
id: mesh-files
intents: [browse mesh files, unified mesh vfs, sync files across mesh nodes, query ssss documents across roots]
surfaces: [page]
panel: network
operations: [vfs]
data: ["vfs:/ok", "vfs:/localRoots", "vfs:/meshNodes"]
---

<style>
  .mesh-vfs-block { padding:var(--spacing-md); background:var(--color-surface); border:1px solid var(--color-border); }
  .mesh-vfs-block h2 { margin-top:0; }
</style>
<section class="mesh-vfs-block">
  <h2>Unified Mesh Files</h2>
  <p>Inspect local workspace roots and enrolled mesh nodes under canonical <code>vfs://&lt;node&gt;/&lt;root&gt;/&lt;path&gt;</code> URIs with SHA-256 version preconditions.</p>
</section>
