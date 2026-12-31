---
type: ui-chunk:chunk
plugin: mesh
id: node-selection-proof
title: Choose a mesh node with verified capabilities
description: Use current reachability and installed harness observations to narrow the list of candidate execution nodes.
timestamp: "2026-11-08T23:12:00Z"
intents: [choose a mesh node for work, check which peer has a harness, verify a node can run the required runtime]
surfaces: [page]
panel: network
operations: [nodes, doctor, capabilities, placement]
data: ["doctor:/0/reachable", "doctor:/0/runtimes", "doctor:/0/harnesses", "capabilities:/nodes", "placement:/recommended", "placement:/candidates", "placement:/admitted"]
---
<section>
  <h2>Check a node against the work it needs to run</h2>
  <p>Start with the enrolled roster, then inspect the fleet execution probe. Probe fresh CPU, RAM, home-volume disk, load and runtime evidence. Submit typed constraints to the placement command. Review the selected node and rejected candidates. An advisory result is not compute admission; the Project Manager grants admission separately.</p>
</section>
