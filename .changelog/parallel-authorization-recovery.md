---
tempo-evm: patch
---

Converting an EIP-7702 or Tempo transaction recovers its authorization authorities in parallel when the list has at least 16 entries. Tempo transactions now recover their authorization list once at conversion, when the gas limit covers it, instead of one signature at a time during execution.
