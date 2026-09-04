# Week 9 — Quiz

Ten questions. Closed-book. Aim for 25 minutes. Answers and reasoning at the bottom; do not scroll until you have written your own.

---

## Question 1

The NIST SP 800-61 Rev. 2 incident-response lifecycle has four phases. Name them, in order, and write one sentence per phase about what the phase produces (its primary output artefact).

<details>
<summary>Answer</summary>

**What happened?** (one sentence, plain language, no jargon)

</details>

---

## Question 2

In the first-thirty-minutes runbook from Lecture 1 § 2.1, the order of steps is **CONFIRM → CLASSIFY → CONTAIN → NOTIFY → LOG**. Why is *CONTAIN* placed before *NOTIFY* rather than the reverse? Defend the ordering in 75 words or fewer.

<details>
<summary>Answer</summary>

**When did it happen, and when did we find out?** (timestamps, simple — "the attacker was on our network from X to Y; we detected at Z")

</details>

---

## Question 3

RFC 3227 § 2.1 lists evidence in order from most volatile to least. Place the following four artefact classes in the correct order from *most volatile* (acquire first) to *least volatile* (acquire last):

A. The current contents of the `/etc/passwd` file on the affected host.
B. The on-disk contents of `~/.bash_history` for the compromised user.
C. The list of TCP connections currently open on the affected host.
D. The host's `wtmp` file.

<details>
<summary>Answer</summary>

**What is the impact?** (customer-data exposure scope, downtime, financial estimate if known)

</details>

---

## Question 4

You acquire a memory image with AVML on an Ubuntu 24.04 host. You then move the image to a separate analysis host and attempt to open it with `vol -f memory.lime linux.pslist`. Volatility 3 fails with "no suitable symbol table found".

Which of the following is the **most likely** cause, and what is the canonical resolution?

A. The dump file is corrupt; re-acquire.
B. Volatility 3 needs a symbol table for the specific kernel version of the host the dump was taken from; install or generate the symbol table.
C. AVML and Volatility 3 are incompatible; use LiME instead.
D. The analysis host needs to be running the same Ubuntu version as the target.

<details>
<summary>Answer</summary>

**What did we do?** (containment, eradication, recovery — one sentence each)

</details>

---

## Question 5

The `auth.log` line below appears in a host's log:

```text
May 14 02:47:32 web-prod-02 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash
```

State, in plain language, what the line says — who, what, where, when, with what privilege. Identify one significant *gap* in the information the line provides relative to what an IR analyst would want to know.

<details>
<summary>Answer</summary>

**What is the status now, and what are we changing?** (closed / monitoring; the two or three top action items)

Order rationale: executives read top-to-bottom and often stop after the first 50 words; the order maximises the value of the first 50 words. *Impact* before *what we did* is deliberate — the audience needs to size the problem before reading the response. *Status now* last because it is the question the audience will ask next and the summary answers before they have to.

</details>

---

## Question 6

You are reading an `nginx` `access.log` and you find the following request:

```text
198.51.100.7 - - [14/May/2026:02:46:36 +0000] "GET /.git/HEAD HTTP/1.1" 200 23 "-" "Mozilla/5.0 zgrab/0.x"
```

(a) What is the attacker probably trying to discover with this request?

(b) Which OWASP Top 10 2021 category does the success of this request implicate?

(c) Cite the matching MITRE ATT&CK technique by ID and name.

<details>
<summary>Answer</summary>

(a) The attacker is trying to discover whether the host has an exposed `.git/` directory — a `200` response to `GET /.git/HEAD` means the application's source repository is directory-listable, which exposes the repository contents (and therefore secrets that were ever committed and not fully scrubbed: AWS keys, SSH keys, database passwords, the application's secret signing key, ...).

(b) **A05 Security Misconfiguration** is the primary OWASP Top 10 2021 category — a misconfigured web server is exposing a directory it should not.

(c) **MITRE ATT&CK T1190** *Exploit Public-Facing Application* — the attacker is exploiting a misconfiguration in a public-facing application to obtain information. A defensible secondary mapping is **T1083** *File and Directory Discovery*.

</details>

---

## Question 7

A Sysmon event with ID **1** records what kind of event on a Windows host? Sysmon event ID **3** records what kind of event? Why are these two specifically the highest-cited Sysmon events for incident response?

<details>
<summary>Answer</summary>

Sysmon **event 1** records **process creation**: each new process that starts is logged with its full command line, parent process, image path, and hashes (MD5, SHA-1, SHA-256, IMPHASH).

Sysmon **event 3** records **network connections**: each outbound (and optionally inbound) TCP/UDP connection made by any process.

These two events together cover most of the visibility required to detect modern Windows intrusions: event 1 catches Living-Off-The-Land techniques (an attacker running `powershell.exe -enc <base64-payload>` shows up at event 1 with the full command line, which most rules can match); event 3 catches the network half of C2 traffic. They are also the two events whose volume an EDR or SIEM can handle without being overwhelmed; the other event IDs (image loads, registry writes) generate much higher volume and require careful filtering.

</details>

---

## Question 8

Your team's incident-log policy is "every entry has a timestamp, an actor, and a description; entries are appended, never edited." A junior analyst proposes that, when a fact in an earlier entry turns out to be wrong, the entry should simply be corrected so the log reads cleanly.

Write a 75-word rebuttal explaining why the append-only rule is correct and what the alternative *would have to* sacrifice. Reference one specific consequence in a regulated industry.

<details>
<summary>Answer</summary>

Editing prior entries breaks the log's evidentiary value. The append-only rule means the log can be cryptographically attested at any point in time: a `git log -p` will show every change to the log file in order, with the actor and timestamp of each change. An edited prior entry cannot be distinguished from a forged prior entry. In a regulated industry — for example, a HIPAA-covered entity — the breach-notification timeline runs from the moment the team became *aware* of the incident; if the log can be edited, regulators have no way to confirm the awareness timestamp, and the safest assumption (the earliest possible awareness) is also the worst for the organisation.

</details>

---

## Question 9

The mini-project's attacker, after gaining root, ran the sequence `history -c && rm ~/.bash_history && exit`. The on-disk bash_history file is therefore empty by the time the analyst arrives.

(a) Name one tool, and one specific plugin within that tool, that can sometimes recover the cleared bash history from a memory image of the affected host.

(b) State one precondition for the recovery to succeed.

<details>
<summary>Answer</summary>

alternative

(a) **Volatility 3 / `linux.bash`** as above is the standard. An honourable mention is the `bashhistory` plugin in older Volatility 2 and the equivalent in Rekall.

</details>

---

## Question 10

You are writing the *Executive Summary* section of a post-incident report for an audience of three executives and one outside lawyer. The summary is capped at 200 words and must answer exactly five questions. State the five questions in the order the summary should answer them, and justify the order in one sentence.

<details>
<summary>Answer</summary>

The five questions, in order:

</details>

---
