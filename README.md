# C6 · Cybersecurity Crunch

> A free, open-source **12-week defensive + authorized-offensive security track**. From the Linux security model to a final capture-the-flag exercise — entirely on machines you own, on legal training platforms, or with written authorization. C1 + C14 graduate → junior security engineer / red-team intern.

[![License: GPL v3](https://img.shields.io/badge/License-GPL%20v3-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![Built in the open](https://img.shields.io/badge/built-in%20the%20open-EF4444.svg)](https://github.com/CODE-CRUNCH-CLUB)

C6 teaches **how systems fail, and how to defend them.** Defensive work is the bulk of the curriculum. Offensive techniques are practiced *only* on machines you own, on legal training platforms (picoCTF, OverTheWire, HackTheBox starter rooms, TryHackMe, VulnHub), or with explicit written permission.

> **Read this first.** Testing systems without authorization is a felony in most jurisdictions and an immediate ejection from this program. We're serious about it. See the [Code of Conduct](#code-of-conduct) below.

---

## Pathway summary

- **Full-time:** 12 weeks · ~36 hrs/week · ~432 hours
- **Working-engineer pace:** 6 months · ~18 hrs/week
- **Evening / college-club pace:** 1 year · ~9 hrs/week

See [`SYLLABUS.md`](SYLLABUS.md) for the full 12-week breakdown across four phases (Foundations · AppSec · Offensive & Defensive Tooling · Operations, Crypto, Capstone).

---

## Standards & equivalency

> C6 stands in for a university's introductory computer-security course, and for the applied halves of its networks and cryptography courses.

**University equivalent.** Three of them, not one. **Introduction to Computer Security** — `CIS 4360`, `CS 4235`, `CS 161`. **Computer Networks** — `CNT 4713`, `CS 3251`, `CS 168`. **Cryptography** — `CIS 4361`, `CS 4830`, `6.875`.

Coverage: **full** against Introduction to Computer Security, **partial** against the other two, and partial has a precise meaning in each case rather than meaning "most of it".

Against **Computer Networks**, partial is a matter of subject rather than depth. C6 teaches the network a defender has to read — addressing, the TCP state machine and its handshake, DNS, TLS, the wire signature of each application protocol, stateful connection tracking, ingress and egress filtering, and segmentation — and it teaches that material to the depth a networks section would want, because a defender who cannot read a capture is guessing. What it does not teach is networking *as its own subject*: the layered model walked bottom to top for its own sake, routing algorithms and the protocols that implement them, and congestion control. Those are the three rows marked `lighter` below and they are the ledger's declared gap.

Against **Cryptography**, partial is a matter of the mathematics. C6 teaches the practitioner half in full: which primitive to reach for and which never to touch, authenticated encryption, hashing against message authentication against password storage, cryptographic randomness, key exchange and keys-as-identity in a deployed tunnel, key generation, storage and rotation, and the operational mistakes that flatten all of it. It does not teach number theory, it does not prove a security reduction, and it asks the learner to *select* primitives rather than to construct them. Those three are the remaining `lighter` rows.

C6 carries no credit, no transcript entry, no accreditation and no proctored exam. The equivalence is one of **content and skill**: the outcomes below are taught here at the same depth or deeper except where a row says otherwise, and every one of them is assessed. What a registrar records is not something an open repository can give you.

| University outcome | Where this course teaches it | Depth |
| --- | --- | --- |
| **Computer Security** — the security mindset, the CIA triad and what it leaves out, and the discipline of using *asset*, *threat*, *vulnerability* and *risk* to mean four different things | [Week 01](curriculum/week-01-security-mindset-and-linux-security/) | same |
| **Computer Security** — the operating system's access-control model: users, groups, permission bits, `setuid`, capabilities, mandatory access control, and least privilege applied to a real configuration | [Week 01](curriculum/week-01-security-mindset-and-linux-security/) | same |
| **Computer Security** — threat modelling: data-flow diagrams, trust boundaries, STRIDE per element and per flow, and attack trees | [Week 03](curriculum/week-03-threat-modeling-and-risk/) | deeper |
| **Computer Security** — risk assessment: likelihood and impact, DREAD, qualitative bucketing, and where the multiplication of two soft numbers becomes false precision | [Week 03](curriculum/week-03-threat-modeling-and-risk/) | deeper |
| **Computer Security** — the common vulnerability classes: injection, broken access control, misconfiguration, insecure deserialisation, server-side request forgery | [Week 04](curriculum/week-04-owasp-top-10-python/) | same |
| **Computer Security** — authentication, authorisation, identification and session management as four separate failure modes, with password storage and session-token entropy treated properly | [Week 04](curriculum/week-04-owasp-top-10-python/) | same |
| **Computer Security** — secure programming: the language and standard-library constructs that turn ordinary code into remote code execution, and the static analysis that finds them | [Week 05](curriculum/week-05-secure-coding-python/) | deeper |
| **Computer Security** — supply-chain risk: dependency inventory, advisory databases, lockfiles, and the audit that runs on every push | [Week 05](curriculum/week-05-secure-coding-python/) | deeper |
| **Computer Security** — auditing an implementation somebody else wrote and defending the judgement in writing | [Week 06](curriculum/week-06-code-review-for-security/) | deeper |
| **Computer Security** — reconnaissance against a networked host: discovery, port scanning, service and version detection, and what each costs on the wire | [Week 07](curriculum/week-07-authorized-recon-and-scanning/) | same |
| **Computer Security** — web application security in practice: exploit the class by hand, then patch it and demonstrate that the patch holds | [Week 08](curriculum/week-08-web-application-security-hands-on/) | deeper |
| **Computer Security** — intrusion detection and incident response: detect, contain, eradicate, recover, review | [Week 09](curriculum/week-09-incident-response-and-log-forensics/) | deeper |
| **Computer Security** — digital forensics: timeline reconstruction from system logs, memory acquisition, order of volatility, and evidence integrity | [Week 09](curriculum/week-09-incident-response-and-log-forensics/) | deeper |
| **Computer Security** — defence in depth for an operated environment: host and gateway firewall policy, an intrusion-detection sensor, an encrypted tunnel, and segmentation | [Week 10](curriculum/week-10-network-defense-firewalls-ids-vpn/) | same |
| **Computer Security** — access control at scale: identity-based, resource-based and attribute-based policy, organisation-wide guardrails, and the evaluation order that decides a request | [Week 11](curriculum/week-11-cloud-security-iam-and-misconfig/) | deeper |
| **Computer Security** — professional ethics and the law a practitioner works under, applied to a decision about whether a given action is authorised | [Week 07](curriculum/week-07-authorized-recon-and-scanning/) | deeper |
| **Computer Security** — responsible disclosure of a defect to the people who own the code | [Week 12](curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/) | deeper |
| **Computer Networks** — addressing and the address plan: IPv4 and IPv6, CIDR, private and link-local ranges, and what a prefix length means operationally | [Week 02](curriculum/week-02-networking-for-security/) | same |
| **Computer Networks** — the transport layer: TCP against UDP, the state machine, the three-way handshake, and the half-open and reset cases | [Week 02](curriculum/week-02-networking-for-security/) | same |
| **Computer Networks** — the application layer: DNS query and response, HTTP, and what TLS does and does not conceal | [Week 02](curriculum/week-02-networking-for-security/) | deeper |
| **Computer Networks** — diagnose a network that is misbehaving: capture on an interface, filter, follow a conversation, and say what the traffic is | [Week 02](curriculum/week-02-networking-for-security/) | deeper |
| **Computer Networks** — the gateway's behaviour: forwarding, address translation, and stateful connection tracking as the kernel implements it | [Week 10](curriculum/week-10-network-defense-firewalls-ids-vpn/) | same |
| **Computer Networks** — the layered model taught as its own subject, bottom to top, including the link layer, framing and switching | [Week 02](curriculum/week-02-networking-for-security/) | lighter |
| **Computer Networks** — routing: how a path is chosen, and the distance-vector, link-state and inter-domain protocols that choose it | [Week 02](curriculum/week-02-networking-for-security/) | lighter |
| **Computer Networks** — congestion control, flow control and the transport layer's own performance behaviour | [Week 02](curriculum/week-02-networking-for-security/) | lighter |
| **Cryptography** — symmetric encryption: authenticated encryption, mode selection, and the modes and constructions never to reach for | [Week 04](curriculum/week-04-owasp-top-10-python/) | same |
| **Cryptography** — hash functions and message authentication: what a hash guarantees, where a keyed MAC belongs, and why password storage is a different problem with a different answer | [Week 04](curriculum/week-04-owasp-top-10-python/) | same |
| **Cryptography** — randomness: what a cryptographic generator is for, and why the general-purpose one is predictable from its own output | [Week 05](curriculum/week-05-secure-coding-python/) | same |
| **Cryptography** — public-key primitives in use: elliptic-curve key exchange, keys as identity, and an authenticated handshake pattern read from the specification that defines it | [Week 10](curriculum/week-10-network-defense-firewalls-ids-vpn/) | same |
| **Cryptography** — protocols: what TLS establishes, what it leaves on the wire, and how a modern tunnel is assembled from one fixed set of primitives instead of a negotiation | [Week 02](curriculum/week-02-networking-for-security/) | same |
| **Cryptography** — key management: generation, storage, rotation, exposure response, and the recovery identity you hold for the day the ordinary path is gone | [Week 11](curriculum/week-11-cloud-security-iam-and-misconfig/) | deeper |
| **Cryptography** — recognise a cryptographic failure in code and in an audit report, and say which guarantee it breaks | [Week 08](curriculum/week-08-web-application-security-hands-on/) | deeper |
| **Cryptography** — the number theory the primitives are built on, worked rather than cited | [Week 04](curriculum/week-04-owasp-top-10-python/) | lighter |
| **Cryptography** — security definitions and proofs: reductions, adversary models, and what "secure" means formally | [Week 04](curriculum/week-04-owasp-top-10-python/) | lighter |
| **Cryptography** — constructing a primitive rather than selecting one | [Week 05](curriculum/week-05-secure-coding-python/) | lighter |

Every row above points at a week that **assigns work** on that outcome — an exercise, a challenge, a homework problem, a quiz item or the week's mini-project — not merely a week that mentions it.

**The industry bar.** What an employer expects of somebody paid to do security work, and where this course makes the learner do it. Several C6 deliverables are not programs — a Rules-of-Engagement document, a post-incident report, a firewall and sensor plan, a disclosure package — so where the practice is not code, the row says what the equivalent practice is in the medium the deliverable actually uses, and says plainly where the course specifies work rather than shipping it.

| What the job expects | Where this course does it |
| --- | --- |
| Work lands as a commit in a repository you own, not a file on your desktop | Every week ends with a push to a portfolio repository; from Week 10 the submission is a named branch and a pull request whose description links every deliverable by relative path — [`curriculum/week-10-network-defense-firewalls-ids-vpn/README.md`](curriculum/week-10-network-defense-firewalls-ids-vpn/README.md) |
| You read code you did not write and form a judgement on it | [`curriculum/week-06-code-review-for-security/mini-project/README.md`](curriculum/week-06-code-review-for-security/mini-project/README.md) — a full security review of a real pull request, comment by comment, with a blocking finding or a reasoned approval, written in the five-anchor format (location, hazard, reference, suggestion, severity) |
| Tests exist, and the command to run them is written down | [`curriculum/week-08-web-application-security-hands-on/mini-project/starter/README.md`](curriculum/week-08-web-application-security-hands-on/mini-project/starter/README.md) — the regression harness is specified with its command and its expected output, `0/9 exploits closed` before the patches and `9/9` after. Be plain about what that means: the starter's Python files are not in this tree. The learner builds the harness from that specification, and Weeks 04 and 05 require a static-analysis and test workflow in the audited repository — this curriculum repository ships no test suite of its own |
| You read a real error instead of guessing | The `Common failures` and `Common failure modes` sections carried by the Week 07 through Week 12 exercises, challenges and mini-projects — [`curriculum/week-08-web-application-security-hands-on/exercises/exercise-02-exploit-the-top10-classes.md`](curriculum/week-08-web-application-security-hands-on/exercises/exercise-02-exploit-the-top10-classes.md). These name the symptom and the fix in prose; they do not paste captured tracebacks, and Weeks 01 through 06 carry hints and acceptance criteria rather than a failure section |
| Dependencies are isolated per project | Every week's prerequisites specify a virtual environment or an isolated tool install — [`curriculum/week-05-secure-coding-python/README.md`](curriculum/week-05-secure-coding-python/README.md) |
| Tooling used the way a team uses it — a static analyser, a dependency auditor and a policy scanner, configured once and run over everything on every push | [`curriculum/week-05-secure-coding-python/lecture-notes/03-bandit-semgrep-pip-audit-in-CI.md`](curriculum/week-05-secure-coding-python/lecture-notes/03-bandit-semgrep-pip-audit-in-CI.md), with the workflow file itself a required deliverable of the Week 05 mini-project; Week 11 repeats the pattern for infrastructure definitions |
| Findings are written in the format the trade uses | [`curriculum/week-07-authorized-recon-and-scanning/mini-project/README.md`](curriculum/week-07-authorized-recon-and-scanning/mini-project/README.md) — scope, methodology, executive summary, technical findings, command log, raw-output appendix |
| Work that is not code is still held to a standard and still reviewed | [`curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/README.md`](curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/README.md) — a published rubric that weights project selection, threat model, scanner runs, triage, reproduction, disclosure package, disclosure log and post-mortem, and that fails a spectacular finding delivered badly |
| The output is portfolio-grade: a stranger can read it and know what you can do | [`curriculum/week-08-web-application-security-hands-on/mini-project/README.md`](curriculum/week-08-web-application-security-hands-on/mini-project/README.md) — the acceptance criteria include a first-five-minutes test on the repository README |
| You can say what you are authorised to do before you do it | [`curriculum/week-07-authorized-recon-and-scanning/lecture-notes/01-rules-of-engagement-and-scope.md`](curriculum/week-07-authorized-recon-and-scanning/lecture-notes/01-rules-of-engagement-and-scope.md) — the scope document, the escalation contacts, the emergency stop, and the data-handling terms, written before the first packet |

**Beyond both bars.** Clearing the two floors is entry, not success. Open any of these and check it in under a minute.

| What we add | Which bar it beats | Where it lives |
| --- | --- | --- |
| From Week 07 on, every exercise set publishes its worked solutions in the same folder as the exercises — full payloads, full patches, full reasoning, nothing held back until a deadline | both | [`curriculum/week-07-authorized-recon-and-scanning/exercises/SOLUTIONS.md`](curriculum/week-07-authorized-recon-and-scanning/exercises/SOLUTIONS.md) |
| Every quiz publishes its own answer key in the same file, folded, so a learner marks themselves the hour they finish rather than the week after | university | [`curriculum/week-01-security-mindset-and-linux-security/quiz.md`](curriculum/week-01-security-mindset-and-linux-security/quiz.md) |
| The law is taught as course material, not as a warning label — the statutes by name and section, the published charging policy, the safe-harbour clauses and their conditions, and a signed scope document the learner writes before touching anything | both | [`curriculum/week-07-authorized-recon-and-scanning/lecture-notes/01-rules-of-engagement-and-scope.md`](curriculum/week-07-authorized-recon-and-scanning/lecture-notes/01-rules-of-engagement-and-scope.md) |
| The capstone leaves the laptop: a real defect in real software, disclosed privately to a real maintainer, with a severity vector, a weakness identifier, an embargo, a disclosure log and a post-mortem — and a documented negative result is a passing outcome | both | [`curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/lecture-notes/03-coordinated-disclosure-cve-ghsa-and-certcc.md`](curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/lecture-notes/03-coordinated-disclosure-cve-ghsa-and-certcc.md) |
| Evidence discipline as a graded requirement — every artefact hashed at acquisition, recorded in a custody log, and re-verified at every transfer, with a submission that fails review if an artefact arrives without its hash | industry | [`curriculum/week-09-incident-response-and-log-forensics/mini-project/starter/custody-log-template.md`](curriculum/week-09-incident-response-and-log-forensics/mini-project/starter/custody-log-template.md) |
| Operations templates shipped as starters, so the deliverable is the artefact an auditor reads rather than a description of one — topology and addressing plan, allowed-flow matrix, and a runbook for the three operations that actually recur | industry | [`curriculum/week-10-network-defense-firewalls-ids-vpn/mini-project/starter/`](curriculum/week-10-network-defense-firewalls-ids-vpn/mini-project/starter/) |
| Weeks that state in writing what they are *not*, and hand the excluded material to a later course by name, so the limit of the claim is on the page a learner reads | university | [`curriculum/week-11-cloud-security-iam-and-misconfig/README.md`](curriculum/week-11-cloud-security-iam-and-misconfig/README.md) |
| The learner ends holding something public rather than a grade — the capstone names eleven artefacts it wants on disk, down to the disclosure log and the post-mortem, and every one of them is readable by a stranger | both | [`curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/README.md`](curriculum/week-12-capstone-vulnerability-discovery-and-disclosure/README.md) |

**Gaps we declare.** Six, and they are the six the ledger records. Against Computer Networks: C6 does not teach the layered model as a subject in its own right, it does not teach routing or the protocols that implement it, and it does not teach congestion control — it teaches the network a defender reads rather than the network an engineer builds. Against Cryptography: C6 does not teach the number theory the primitives rest on, it does not prove a security reduction, and it asks the learner to select a primitive rather than construct one. Separately, and outside the ledger's scope, this curriculum repository ships no test suite and no build pipeline of its own; the tests and the pipeline are deliverables the learner produces in Weeks 04, 05 and 08 against their own code, and the Week 08 starter's runnable files are specified in its README rather than committed here. There are no `Under the hood` sections anywhere in C6; the depth a learner would find in one is instead carried inline in the lecture notes and in the stretch-goal reading lists.

---

## What you will be able to do at the end of 12 weeks

- **Read** a security advisory, understand the CVE, reproduce it in a lab, and write the patch.
- **Audit** a Python codebase for the OWASP Top 10 and find at least one real instance.
- **Perform** an authorized network scan with `nmap`, interpret the results, write a remediation memo.
- **Capture and analyze** packet traces with `tcpdump` / Wireshark, identify suspicious patterns.
- **Set up and exploit (in your own lab)** common Linux privilege escalations — and explain how to prevent each.
- **Write Python tooling** for security work: log parsers, scanners, payload generators, IOC matchers.
- **Understand cryptography enough to not break it.**
- **Conduct an incident-response drill** end-to-end: detect → contain → eradicate → recover → review.
- **Compete in CTFs** at the intermediate level — picoCTF, OverTheWire, a small HackTheBox box.

---

## Who this is for

- **C1 graduate** with a security interest.
- **System / network engineer** ready to move toward security work.
- **Junior developer** who wants to ship safer code.
- **Learner or club member** preparing for university capture-the-flag teams.

Not for: people seeking a "how to hack" thrill course (this is engineering work, not a heist film), nor people without Linux comfort (do [C14](../C14-CRUNCH-LINUX/) first).

---

## Prerequisites

- **C1 Weeks 1–11** completed (Python, basic web, basic SQL, testing).
- **C14 · Crunch Linux** completed *or* equivalent comfort with bash, `ssh`, file permissions, services.
- Willingness to read RFCs, advisories, and post-mortems.
- The ability to take notes obsessively.

---

## Code of conduct

- All offensive techniques are practiced **on machines and networks you own**, on **legally accessible training platforms**, or **with explicit written permission** from the owner.
- Bug-bounty programs are an excellent way to apply skills legitimately. Always read the scope carefully.
- Reporting a vulnerability responsibly is itself a security skill. Week 11 dedicates time to coordinated disclosure.
- **Do not** test systems without authorization. It is a crime in most jurisdictions, immediately career-ending, and ethically wrong.

If a learner is observed doing offensive work outside authorized environments, they are removed from the program. There are no second chances on this. The cybersecurity field's reputation depends on practitioners taking authorization seriously.

---

## What you ship

By the end of the program, a `crunch-sec-portfolio-<yourhandle>` GitHub repo containing:

1. A **threat model** for a real system (Week 1).
2. An **annotated PCAP** of your own home-network traffic (Week 2).
3. A **patched vulnerable web app** with all 10 OWASP categories fixed and documented (Week 4).
4. A **security code review** on a real open-source PR (Week 6).
5. A **CTF write-up** for one HackTheBox starter or VulnHub box (Week 8).
6. A **small home SIEM setup** with three custom detection rules (Week 9).
7. An **end-to-end encrypted note tool** built with the `cryptography` library (Week 10).
8. An **incident-response tabletop write-up** (Week 11).
9. A **pen-test report** for the Week-12 capstone CTF — executive summary, technical findings, remediation roadmap (Week 12).

That portfolio is what you point hiring managers at.

---

## Tools (all free, all open-source)

| Tool | Role |
|------|------|
| **Linux** | The work environment. Kali (live or VM), Ubuntu, or your own. |
| **Python 3.11+** | Custom tooling |
| **nmap · masscan** | Network discovery |
| **Wireshark · tcpdump** | Packet analysis |
| **Burp Community · mitmproxy** | Web traffic interception |
| **bandit · semgrep · pip-audit** | Python static analysis & supply-chain audit |
| **Wazuh / Loki + Grafana** | SIEM-lite |
| **YARA** | File pattern matching |
| **cryptography (Python library)** | Crypto primitives — use, don't roll your own |
| **TryHackMe · HackTheBox · picoCTF · OverTheWire · VulnHub** | Legal training grounds |

No paid certifications required. No proprietary scanners. No vendor-locked SIEMs.

---

## Next track after C6

- **[C15 · Crunch DevOps](../C15-CRUNCH-DEVOPS/)** — for the production-operations side of security.
- **OSCP / Pentest+ / Security+** — vendor certifications worth pursuing after C6, with the practical groundwork now done.
- **[pwn.college](https://pwn.college)** — free, deep OS / binary exploitation if you want to specialize in that direction.

---

## License

GPL-3.0. See [LICENSE](LICENSE).

---

*C6 is part of the Code Crunch open-source curriculum.* [Master catalog ↗](../MASTER-CURRICULUM.md) · [Brand family ↗](../../assets/brand/BRAND-FAMILY.md)
