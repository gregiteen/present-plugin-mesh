---
type: ui-chunk:chunk
title: Where is the operator?
description: Read the authenticated requesting-device receipt separately from machine reachability and the receipt execution host.
timestamp: "2026-12-31T05:45:00Z"
plugin: mesh
id: operator-presence
intents: [where is the operator, current paired device, remote screen share controller, operator presence receipt]
surfaces: [page, right, bottom]
operations: [operator-presence]
data: ["operator-presence:/state", "operator-presence:/reason", "operator-presence:/expires_at", "operator-presence:/observation_host", "operator-presence:/routing_allowed"]
---

<section>
  <h2>Where is the operator?</h2>
  <p>Only an opted-in request from an Auth-paired client identifies that requesting device. A CLI or unpaired dashboard reports unknown. It does not identify a physical location or the person controlling a remote screen.</p>
  <p>Receipt execution host, session host, network reachability and requester are separate. Do not route automatically.</p>
</section>
