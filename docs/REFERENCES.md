# Primary references

## Kernel changes

- `b28573ebfabe` -- "bpf: Remove bpf_probe_write_user() warning message",
  Marco Elver, 2024-11-29:
  <https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=b28573ebfabeca24757e121566bd143a68097030>

## In-the-wild eBPF rootkits

- **VoidLink**
  - Check Point Research: <https://research.checkpoint.com/2026/voidlink-the-cloud-native-malware-framework/>
  - Elastic Security Labs: <https://www.elastic.co/security-labs/threat-command/illuminating-voidlink>
  - Sysdig: <https://www.sysdig.com/blog/voidlink-threat-analysis-sysdig-discovers-c2-compiled-kernel-rootkits>
- **LinkPro**
  - Synacktiv: <https://www.synacktiv.com/en/publications/linkpro-ebpf-rootkit-analysis>
  - Wiz: <https://threats.wiz.io/all-incidents/ebpf-rootkit-targeting-aws-and-linux-environments>
  - Malpedia: <https://malpedia.caad.fkie.fraunhofer.de/details/elf.linkpro>
- **Atomic Arch**
  - Sonatype: <https://www.sonatype.com/blog/atomic-arch-npm-campaign-adds-malicious-dependency>
  - Cloud Security Alliance: <https://labs.cloudsecurityalliance.org/research/csa-research-note-aur-supply-chain-ebpf-rootkit-20260614-csa>
- **Cross-family detection analysis**
  - Datadog Security Labs: <https://securitylabs.datadoghq.com/articles/detection-primitives-for-ebpf-rootkits/>

## Test targets

- **bad-bpf**: <https://github.com/pathtofile/bad-bpf>
- **Diamorphine**: <https://github.com/m0nad/Diamorphine>

All links point at primary sources or the original vendor analysis.
