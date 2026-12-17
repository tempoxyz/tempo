---
tempo-evm: patch
tempo-alloy: patch
tempo-chainspec: patch
---

Block import reports each block's signature recovery cost from the gas schedule, so blocks carrying post-quantum signatures recover senders in parallel. Updated the reth dependencies to a revision whose engine uses that cost to pick parallel conversion and skip the serial head.
