# Paper 2: changes for the editor

**Files:** `paper2_ids.tex` and `refs_paper2.bib`. Line numbers refer to the version dated 22 Dec 2026.
**Prepared by:** the development side, updated 26 Dec 2026, from **both** review lists (15 points and 10 points). Each comment was checked against the code and the stored results.

## How to use this file

| Part | What it is | Who acts |
|---|---|---|
| A | Edits that can be made now. "Find" is the current text, "Replace with" is the new text. | Editor |
| B | Status of the experiments. | Reference |
| C | Information only the authors can give. | Authors |
| D | Where each point of the two reviews is handled. | Reference |

**If you already copied text or numbers from an earlier version of this file, replace A1, A2, A3, A5, A6, A7, A9, A11, A12 and A13.** A17 (order of the tables) is new. A8, A10, A15 and A16 keep their numbers. In A14, only the notes on the discussion and conclusion changed.

**What changed on 26 Dec 2026.** The main results (A12, A13) were rerun with a road map from separate traffic and with thresholds calibrated for urban traffic. They are lower than before and replace all earlier official-partition numbers. Later the same day, the complete pipeline and the fusion comparison were repeated with all five trained models, and the means replaced the single run. **If you copied A2, A5, A11, A12 or A13 before this, copy them again.**

**Earlier changes.** The experiments behind Tables II–V were rerun with separate road maps and without double-counted broadcasts. On 25 Dec 2026 the `position_overlap` check was corrected (A5), and the live system was extended to message rates up to 10 Hz and dense traffic (A16).

**Main results.** The official test partitions (A12) are the main results, and the abstract (A2) and conclusion (A11) use them. The older 5-split results (Tables II and III, A8) are a supporting check.

### The findings that matter most

1. The headline 91.3 % includes Sybil ghosts and a road map built partly from test vehicles. Without both, on the official test partitions, the classifier detects **75.5 ± 3.2 %** of attackers on the highway at a **0.6 ± 0.1 %** false-alarm rate, and **87.9 ± 0.4 %** in the city at **1.9 ± 0.3 %** (A12). With the physics rules, the complete pipeline detects 84.1 ± 1.6 % and 87.9 ± 0.4 %. On our own five splits the classifier detects 85.3 ± 2.4 % at 2.0 ± 1.5 % (A8).
2. **"No honest vehicle is revoked" is no longer true.** On the official test partitions, **at most 1 of 476 honest highway vehicles and on average 13 of 1,019 honest city vehicles** are revoked (A12). On our own test split it is 1 of 97 (A8).
3. **The road map does less than the paper says.** It exposes constant position offsets, and on the highway it lowers false alarms, but it does not raise the overall highway detection rate (A8, A12).
4. The dataset labelling error is real but **smaller than the paper says**: 665 messages, not 1,285 (A7). The reviewer did not raise this.
5. VeReMi NextGen has **15** attack types and the paper evaluates 14. The missing one, `constantSpeedOffset`, is now included in the official-partition results (A12).
6. "In a containerised prototype all 14 attacks…" is not accurate. The runs in Table VI use **local processes**; only `suddenStop` was run in Docker, with an earlier detector. The new Table VI covers all 15 VeReMi attack types plus forgery, six runs each: 88 of 90 insider runs are revoked. The two misses are position mirroring in the innermost lane (A10).
7. The adaptive threshold **did fall** below its trained value in one of our own runs, so "never more aggressive" is wrong (A5).
8. **Fusion is what keeps honest vehicles safe.** With the same evidence but no fusion, about 31 of 476 honest highway vehicles and 162 of 1,019 honest city vehicles are revoked, instead of at most 1 and 13 (A13).
9. **Our detector is far ahead of the published one** (CaTch) on the same messages: F1 0.80 against 0.46 on the highway and 0.92 against 0.49 in the city (A13). The exception is urban constant position offsets, where CaTch is better.
10. **Not all dataset pitfalls inflate results**, as the paper claims. Two do; the other two make the detector worse (A13).
11. **The threshold can be poisoned.** Attackers that stay just below it push it to its upper limit. The harm is small: 497 instead of 507 of 522 ordinary attackers are revoked, and no honest vehicle (A14). "Was not steered by any poisoning attack" must go.
12. **The deployed model no longer needs the adaptation.** Trained on varied traffic and sensor noise, it revokes 5 of 4,259 honest vehicles after severe sensor degradation, with or without adaptation. Adaptation still helps a model that was not trained for noise: 2,740 to 555 (A14). This weakens contribution 4 and must be said openly.
13. **"Drift is detected 11.7 s after the sensors degrade" is not valid.** The monitor reports "warning" or "drift" in 90 % of its checks when nothing has changed (A14).
14. **One laptop handles 200 vehicles at up to 10 messages per second each**, but not 400 (A15).
15. **The old system revoked honest vehicles above 2 messages per second and in dense traffic. This is fixed** (A16): 6 instead of 1,431 of 2,570 honest vehicles are revoked on the same new simulated traffic, with the same 284 of 291 attackers.
16. **"Median time to revocation 5.5 s" on VeReMi is wrong; it is 12.0 s** (A8). The evaluation measured to the first evidence instead of the report. No count changes.
17. **An attacker could get an honest vehicle revoked by claiming a position beside it. This is fixed** (A10): in simulated time-delay and replay attacks, 0 instead of 47 of 1,719 honest vehicles are revoked. An attacker that deliberately follows one victim has not been tested.
18. **Calibrating the thresholds for urban traffic did not solve the false revocations:** 12 instead of 14 honest city vehicles are revoked in the same training run (A12). Do not present it as an improvement.
19. **On the highway the classifier varies between training runs**, above all for Sybil identities (49 ± 17 % detected). The complete pipeline is therefore now also reported as the mean of five training runs (A12).
20. **Radio capacity is a tighter limit than processing.** 200 vehicles at 10 messages per second need about 21 Mbit/s with our message sizes (A5).
21. **Two road-side units that hear the same message would revoke after one event** under the current rule. This must be solved before several units are used (A5).

---

# Part A. Edits to make now

## A1. Title, authors, affiliations

**Title (lines 37–39).** The second review gives the title. Replace with:

```latex
\title{When Authentication Is Not Enough: Detecting and Revoking\\
Insider Attackers in V2X Networks}
```

**Author block (lines 41–53).**

- Remove `samir.elsagheer@ejust.edu.eg`. Confirmed: Samir A. ElSagheer is an author of Paper 1 but not of this paper. The address was left over from the Paper 1 template.
- Remove the title "Prof." from the author name.
- Give Ahmed Arafa both affiliations and the email below.

```latex
\author{
\IEEEauthorblockN{Mostafa Mohamed Atef\textsuperscript{1},
                  Ahmed Fikry\textsuperscript{1},
                  Ebrahim Ramadan Diab\textsuperscript{1},
                  Mazen Mohamed\textsuperscript{1},\\
                  Kareem Kamel Elfiky\textsuperscript{1},
                  Ahmed Saber Mohamed\textsuperscript{1},
                  Ahmed Arafa\textsuperscript{1,2}}
\IEEEauthorblockA{\textsuperscript{1}Faculty of Computer Science and Information Technology,\\
Egypt-Japan University of Science and Technology (E-JUST), Alexandria, 21934, Egypt\\
\textsuperscript{2}Department of Computer Science and Engineering, Faculty of Electronic Engineering,\\
Menoufia University, Menouf, Menoufia, 32951, Egypt\\
\small\{mostafa.atef, ahmed.fikry, ebrahim.torad,\\
\small mazen.abohanifa, kareem.elfeky, ahmed.yousef, ahmed.arafa\}@ejust.edu.eg}
}
```

## A2. Abstract (lines 59–86)

Replace the whole abstract. It has about 240 words (limit 250). It gives the false alarms of the full pipeline and the load limit, as the second review asks.

```latex
\begin{abstract}
Vehicles in vehicular ad hoc networks sign their messages, but a signature
proves who sent a message, not that its content is true. An insider with a
valid certificate can still broadcast a false position, speed or heading. We
present a layered misbehaviour detection system for a Security Credential
Management System (SCMS). Certificate checks, physics checks and a
gradient-boosted classifier produce explainable evidence, a fusion stage
combines it into alerts, and the Misbehavior Authority revokes a certificate
only on repeated reports. All evaluation data are simulated. On the predefined
low-density test partitions of VeReMi NextGen, with a road map from separate
traffic, the full pipeline detects 84.1\,\% of the non-Sybil attackers on the
highway and 87.9\,\% in urban traffic, and revokes 64.0\,\% and 80.5\,\% (means of
five training runs). Over 16 replays of the same traffic, it falsely alerts on
34 of 476 honest highway vehicles and 109 of 1{,}019 urban ones, and revokes at
most one and on average 13 of them.
Constant message delays remain undetected. In a prototype built on a published
SCMS implementation, 88 of 90 live insider runs lead to revocation, usually
10--12\,s after the attack starts. On one laptop, one detector process handles
200 vehicles at up to 10 messages per second each, but not 400. Bounded
adaptation of the classifier threshold reduces false revocations for a model
trained without varied sensor noise; the deployed model, trained with it, does not
need it.
\end{abstract}
```

**Keywords (lines 88–92).** Replace with: Vehicular ad hoc networks, V2X security, misbehaviour detection, certificate revocation, security credential management system, evidence fusion, gradient boosting, concept drift.

## A3. Introduction (lines 94–204)

Replace the text from the start of the section to the end of the contribution list (lines 97–178) with the version below. It starts from vehicular ad hoc networks, has four short contributions instead of five long ones, and presents adaptation as a limited safeguard. Keep the overview figure and the outline paragraph after it.

```latex
Vehicular ad hoc networks (VANETs) let vehicles and road-side units (RSUs)
exchange messages directly, without prior acquaintance and over links that
last only seconds. Each vehicle broadcasts Cooperative Awareness Messages
(CAMs) with its position, speed, heading and acceleration, and its neighbours
use them for collision warnings and cooperative manoeuvres. The receivers
cannot rely on a central node to check this content, so a false message is a
safety hazard. The Security Credential Management System
(SCMS)~\cite{whyte2013scms,brecht2018scms,ieee16092} solves the first half of
the problem: each message is signed under a short-lived pseudonym certificate.
Our companion work~\cite{pqascms2026} applies
CRYSTALS-Dilithium~\cite{ducas2018dilithium,fips204} to selected messages of
such a system; CAMs remain signed with ECDSA.

Authentication establishes \emph{who} sent a message, not whether it is
\emph{true}. An insider, such as a compromised on-board unit or a malicious
owner, signs false content with valid credentials. Finding insiders requires
checking whether the claimed motion is plausible and consistent with the
vehicle's history, its neighbours and the
road~\cite{vanderheijden2019survey}. It also requires removing them from the
network by revocation, without revoking honest vehicles.

Three problems separate published detectors from this goal.
\emph{Integration:} most detectors are evaluated as stand-alone
classifiers~\cite{boualouache2023survey,lone2026survey}, although an alert is
not a revocation, and the authority that revokes must tolerate false alarms.
\emph{Evaluation:} V2X datasets contain duplicated receptions, labels per file
and vehicles shared between files, which distort results when
ignored~\cite{sommer2010closed,arp2022dos,kaufman2012leakage}.
\emph{Operation:} sensors degrade and traffic changes, but a detector that
adapts without labels can be poisoned~\cite{gama2014drift,biggio2012poisoning}.

We address them by separating evidence from decision. Each detection layer
emits explainable evidence, a fusion stage turns it into at most one alert per
vehicle and 10\,s, and only the Misbehavior Authority (MA) revokes. Our
contributions are:
\begin{enumerate}
\item A \textbf{layered detection system connected to revocation}, built on a
      published SCMS implementation (Sec.~\ref{sec:arch}). It is measured from
      the first false message to the revoked certificate, including its
      communication overhead and load limit (Sec.~\ref{sec:e2e}).
\item An \textbf{evaluation protocol for VeReMi NextGen}
      (Sec.~\ref{sec:method}) with a road map from separate traffic, a
      measurement of what common mistakes do to the results, and the report of
      a labelling error in one attack scenario.
\item An \textbf{analysis of what each part contributes}
      (Sec.~\ref{sec:results}): the layers, evidence fusion, the road map, the
      revocation rule and the model family, with a published detector as
      baseline.
\item A \textbf{limited safeguard against sensor drift}
      (Sec.~\ref{sec:adapt}): a bounded threshold and reduced trust in the
      classifier. It helps a model that was not trained for sensor noise, but
      brings no measurable benefit to the deployed model, and attackers can
      push the threshold to its bound (Sec.~\ref{sec:adapt_results}).
\end{enumerate}
```

Other places:

- **Line 618.** Delete "An earlier version of our own pipeline fell into the first three pitfalls and reported a message-level F1 above 0.99."
- **Lines 827–828.** Delete "from an earlier version of this project".
- **Fig. 1 caption.** Change "post-quantum aware SCMS" to "SCMS" and "(7) the MA revokes only on independent evidence" to "(7) the MA revokes only on repeated reports".

## A4. Post-quantum framing

CAMs, which carry all the evidence used by the detector, are signed with ECDSA-P256. Only DENMs use Dilithium2, and the Dilithium key is not bound to the certificate. Drop the claim.

| Line | Current text | Change to |
|---|---|---|
| 60 | "Post-quantum signatures authenticate the sender" | Already replaced in A2 |
| 106 | "makes this layer quantum-safe at practical cost by applying CRYSTALS-Dilithium selectively" | "applies CRYSTALS-Dilithium to selected messages; CAMs remain signed with ECDSA" |
| 220 | "makes the credential chain post-quantum aware" | "adds post-quantum signatures for selected messages" |
| 1169 | "Post-quantum signatures make V2X identities trustworthy; they cannot make messages truthful." | "Digital signatures authenticate the sender of a V2X message; they cannot make its content truthful." |

In the conclusion, change "complements a post-quantum aware SCMS" to "complements an SCMS". Keep the existing statement in Section III that DENM verification "establishes integrity but not identity". It is correct.

## A5. Architecture and adaptation (Sections IV and V)

### Feature table (line 355)

The text lists 20 features. The missing one is `has_prev`: whether an earlier message from the same sender exists. Add this table:

```latex
\begin{table}[t]
\caption{The 21 per-message features.}
\label{tab:features}
\centering\footnotesize
\begin{tabular}{@{}rll@{}}
\toprule
\# & Feature & Meaning \\
\midrule
1  & speed & claimed speed (m/s) \\
2  & acceleration & claimed acceleration (m/s$^2$) \\
3  & latency & receive time minus send time (s) \\
4  & beacon interval & time since the sender's previous message (s) \\
5--8 & confidences & claimed position, speed, heading, accel.\ confidence \\
9  & displacement & distance moved since the previous message (m) \\
10 & kinematic error & $\epsilon_{\mathrm{kin}}$ (m) \\
11 & speed consistency & $\epsilon_{v}$ (m/s) \\
12 & heading consistency & $\epsilon_{h}$ (degrees) \\
13 & accel.\ consistency & $\epsilon_{a}$ (m/s$^2$) \\
14 & speed change & current minus previous speed (m/s) \\
15 & heading change & signed change (degrees) \\
16 & neighbour count & senders heard within 300\,m in the last 1.5\,s \\
17 & neighbour distance & distance to the nearest of them (m) \\
18 & has previous & 1 if an earlier message of the sender exists \\
19 & map density & $\log(1+n)$ around the position \\
20 & map heading deviation & angle to the nearest common direction (degrees) \\
21 & map entry rate & share of messages that were a vehicle's first \\
\bottomrule
\end{tabular}
\end{table}
```

Mean, standard deviation, maximum and last value of each feature, plus the history length, give 21 × 4 + 1 = 85 window features. That matches the text.

### The "same place" check (Table I, line 412)

The old check compared a vehicle with the last *reported* position of its neighbours, up to 1.5 s old. A car driving over the spot its leader had just left therefore looked like two cars in one place. This caused about 63 % of the check's hits on benign urban training traffic. The check now compares both vehicles at the same instant.

In the table of plausibility checks, change the condition of `position_overlap` from "nearest neighbour < 2.5 m" to:

```latex
\texttt{position\_overlap}  & nearest neighbour $< 1.5$\,m at the same instant & weak \\
```

Add to the text of "L1":

```latex
For \texttt{position\_overlap}, each neighbour is first moved along its claimed
velocity to the send time of the message being checked. Without this step, a
vehicle that passes the point where its leader sent its last message appears to
overlap with it.
```

Add to Section VI:

```latex
The first evaluation on the urban test partition showed that an earlier version
of this check, which used the last reported positions and a limit of 2.5\,m,
caused false revocations of honest vehicles (19 of 1{,}019 vehicles revoked).
We corrected it and chose the new limit on the training and validation
partitions only. A limit of 1.0\,m gave slightly fewer false revocations but
delayed the detection of simulated Sybil identities, so we use 1.5\,m. The
corrected system was then tested once. The test partition therefore prompted
the correction, but was not used to choose the limit.
```

The classifier's own neighbour-distance feature (feature 17) is unchanged and still uses the last reported position.

### Explanation of Eq. (2) (line 443)

The text says that a repeated weak kind "must be corroborated by a different kind". That is not true for sustained kinds or for the cumulative kinds in C. Replace the sentence "A weak kind that keeps firing therefore counts only once … whereas a lie repeated on every message does." with:

```latex
Weak evidence can therefore raise an alert in three ways. Two different weak
kinds in the same window reach $S=1$ together. A cumulative kind ($k\in C$)
reaches it alone when it occurs twice. And a sustained kind reaches it alone,
because it is present in at least 8 messages and at least 80\,\% of the
sender's messages in the window; at 1\,Hz this means almost every message for
8\,s. Any other weak kind counts once, however often it fires, so intermittent
sensor noise of one kind does not raise an alert.
```

In the "Evidence" subsection (line 324), change "or *weak* (w = 0.5), which requires corroboration" to "or *weak* (w = 0.5), which requires corroboration or repetition".

### Revocation conditions (line 451)

ML and physics evidence are not independent: the classifier's inputs include the same consistency errors (features 10–13) that the physics checks test. Make these changes:

- Replace "independent evidence" and "independent layers" with "evidence from two detection layers" wherever ML and physics are meant. This occurs in the abstract, introduction, Fig. 1 caption, Sections IV and VIII, and the conclusion.
- Add after the list of conditions:

```latex
Condition~(i) does not assume statistical independence: the classifier uses the
same consistency errors as the physics checks, so the two layers can fail
together, for example when a sensor degrades. Condition~(iii) covers attacks
that only one layer can see. Because a sender is alerted at most once every
10\,s, three reports mean that the misbehaviour lasted for at least 20\,s. The
same condition also lets a persistent error of a single layer revoke an honest
vehicle, which is what happens under sensor drift
(Sec.~\ref{sec:adapt_results}).
```

- At line 460, replace "A single alert therefore never leads to revocation (goal G1), while independent or sustained evidence does (goal G2)." with "A single alert therefore never leads to a first revocation."

### "Never more aggressive" (lines 532 and 1075)

Eq. (4) allows the threshold to fall by 0.5 logit, from 0.758 to 0.655 for the deployed model. Under moderate drift it fell to 0.655 in all ten repeated runs. One of 4,259 honest vehicles was revoked there, against none with the fixed threshold.

Find (line 1075): "and by design it never makes the detector more aggressive (P3)". Replace with:

```latex
and the lower bound of Eq.~\eqref{eq:target} limits how much more aggressive
the detector can become. Under moderate drift the threshold fell from 0.758 to
this bound (0.655) in all ten runs, and one of 4{,}259 honest vehicles was
revoked, against none with the fixed threshold
```

At line 532, "can never make the model much more aggressive" may stay, because it says "much".

### Algorithm 1 (line 571) and the text around it

We compared the algorithm, the text and the code line by line. The code is the reference. Replace the whole algorithm. New: which vehicles are in V, what "calm" means, what the fallback changes, that the fallback also works while learning is frozen, and that the median covers only updates that were not skipped.

```latex
\begin{algorithm}[t]
\caption{Adaptation update (every 30\,s of traffic)}
\label{alg:adapt}
\begin{algorithmic}[1]
\STATE $A \leftarrow$ all vehicles heard in the last 600\,s
\STATE $V \leftarrow$ vehicles in $A$ with at least one stored score and no
       corroborated alert so far
\IF{$|V| < 30$} \STATE \textbf{return} (insufficient data) \ENDIF
\STATE $\mathit{drift} \leftarrow \max_{\text{feature}} \mathrm{PSI}(V, \text{reference}) \ge 0.25$
\STATE $f \leftarrow$ share of the vehicles in $V$ heard in the last 120\,s that
       have a stored score $\ge \tau$
\IF{$\mathit{drift}$ \textbf{and} $f \ge 0.30$}
  \STATE $w_{\mathrm{ML}} \leftarrow 0.5$ (fallback); $c \leftarrow 0$
\ELSIF{$w_{\mathrm{ML}} = 0.5$}
  \STATE \textbf{if} $\neg\mathit{drift}$ \textbf{and} $f < 0.15$ \textbf{then}
         $c \leftarrow c+1$ \textbf{else} $c \leftarrow 0$
  \STATE \textbf{if} $c \ge 4$ \textbf{then} $w_{\mathrm{ML}} \leftarrow 1$
\ENDIF
\STATE $B \leftarrow \{v \in V : \operatorname{median}(\text{stored scores of } v) < \tau\}$
\IF{$|B| < 30$} \STATE \textbf{return} (insufficient data) \ENDIF
\IF{share of $A$ with a corroborated alert in the last 600\,s $\ge 0.15$}
  \STATE \textbf{return} (frozen)
\ENDIF
\STATE append $Q_{0.9}(\text{logits of } B) - q_{\mathrm{ref}}$ to $H$;
       $\Delta \leftarrow$ median of the last 5 values in $H$
\STATE \textbf{if} $|\Delta| < 0.5$ \textbf{then} $\Delta \leftarrow 0$
\STATE $t^\star \leftarrow \operatorname{logit}\tau_0 + \operatorname{clip}(\Delta, -0.5, 2)$
\STATE $\tau \leftarrow \sigma\big(\operatorname{logit}\tau + \operatorname{clip}(t^\star - \operatorname{logit}\tau, -0.25, 0.25)\big)$; log the change
\end{algorithmic}
\end{algorithm}
```

Make these changes in the text of Section V so that it says the same:

| Place | Current text | Change to |
|---|---|---|
| P2 | "it learns from vehicles that no layer accuses" | "it learns only from vehicles without recent physics or cryptographic evidence and without a corroborated alert, leaves out vehicles that the classifier flags on most messages" |
| P4 | "it stops learning during an attack" | "it stops moving the threshold during an attack" |
| Presumed-benign sample | "Each such vehicle contributes only its 10 most recent scores" | "While a vehicle is presumed benign, its scores are stored, and only the 10 most recent are kept" |
| Drift monitor | "At least 30 presumed-benign vehicles are required" | "At least 30 vehicles in $V$ (Algorithm~\ref{alg:adapt}) are required" |
| Bounded threshold | "the median, over the last five updates, of" | "the median, over the last five updates that were not skipped, of" |
| Bounded threshold, "frozen" sentence | "Adaptation is frozen (P4)" | "The threshold is frozen (P4)", and add: "The drift monitor and the fallback continue to run." |
| Fallback | "were flagged by the model at least once" | "have at least one stored score above $\tau$" |

### Communication overhead (second review, point 6)

Measured on 26 Dec 2026 with `ids/experiments/overhead.py`; results in `ids/experiments/results/overhead.json`. Put the table and the first text in Section VIII, after the load test, because it is a measurement of the prototype. The architecture section only refers to it.

| Item | Size | Data rate |
|---|---|---|
| CAM with certificate | 1,248 bytes (630 without the 601-byte certificate) | 10.0 kbit/s per vehicle at 1 Hz |
| DENM with Dilithium2 signature and key | 5,344 bytes | 4.3 kbit/s per vehicle, one every 10 s |
| Reports from one IDS, no attacker | 550 bytes each (median) | 8 reports in 25 min, 4 bytes/s |
| Reports, 5 % attackers | 1.8 kB before revocation (median) | 0.2 kB/s before revocation, 3.9 kB/s in total |
| Reports, 25 % attackers | 1.6 kB before revocation (median) | 0.5 kB/s before revocation, 10.1 kB/s in total |
| Revocation list, 100 certificates | 67 kB | 6.7 kB/s per IDS |
| Revocation list, 1,000 certificates | 676 kB (40 kB with identifiers only) | 68 kB/s per IDS |
| Revocation list, 10,000 certificates | 6.8 MB (409 kB with identifiers only) | 677 kB/s per IDS |

The report rows come from 25 minutes of simulated traffic with about 40 vehicles at a time, one run per row. The list is fetched in full every 10 s.

```latex
\subsection{Communication overhead}
\label{sec:overhead}
Table~\ref{tab:overhead} gives the size of every message type in the prototype.
Messages are JSON with hexadecimal keys and signatures, so the sizes are upper
bounds for the compact encoding of the standards. A CAM has 1{,}248 bytes, about
half of them for the certificate, and a DENM has 5{,}344 bytes because of its
Dilithium2 signature and key. At 1\,Hz with one DENM every 10\,s, a vehicle sends
14\,kbit/s. By calculation, 200 vehicles need 2.9\,Mbit/s at 1\,Hz and
20.8\,Mbit/s at 10\,Hz. The latter exceeds a 6\,Mbit/s radio channel, so the load
test of Sec.~\ref{sec:load} measures processing capacity, not radio capacity.

Detection adds no radio traffic between vehicles. With about 40 vehicles on the
road and no attacker, the IDS sent 8 reports in 25\,min. With 5\,\% and 25\,\%
attackers it sent 0.2 and 0.5\,kB/s until the attackers were revoked. A further
86--89\,\% of all reports concerned certificates that were already revoked, which
raises the totals to 3.9 and 10.1\,kB/s. The largest report, for a
denial-of-service attack, had 70\,kB, because a report lists every piece of
evidence. Summarising the evidence and suppressing reports on revoked
certificates would remove most of this traffic; the prototype does neither.

The IDS fetches the complete revocation list every 10\,s. As the prototype
serves it, with evidence, an entry has about 676 bytes, so 1{,}000 revoked
certificates cost 68\,kB/s and 10{,}000 cost 677\,kB/s per IDS. With identifiers
only, an entry has about 41 bytes. Large deployments need such a short list and
updates that contain only the changes.
```

### Several road-side units (second review, point 6)

Add to Section IV, after the revocation policy. This is a design description. **It has not been implemented or tested with several units.**

```latex
\textbf{Several road-side units.} We evaluate one IDS. In a larger deployment,
each RSU runs its own instance for its coverage area, with a road map of that
area, and only the MA and the CRL are shared. Per-vehicle state stays at the
RSU, so the load grows with the vehicles in one coverage area and not with the
network. Three points need care. First, when a vehicle moves to the next RSU,
its history (up to 20 messages) and its evidence (10\,s) start again unless the
RSUs hand them over; reports already sent remain at the MA, which combines them
by certificate. Second, two RSUs that hear the same broadcast raise the same
alert. The two-reporter condition would then revoke after a single event, which
weakens goal G1. In areas of overlap, one RSU must therefore be responsible for
each vehicle, or the MA must count reports on the same broadcasts once. Third,
the MA must authenticate the reporters (Sec.~\ref{sec:threat}). We leave the
implementation and evaluation of several RSUs to future work.
```

**Why the second point matters.** If two units saw all the same traffic and both reported, every honest vehicle that is alerted at least once could be revoked: about 34 of 476 on the highway instead of at most 1, and about 109 of 1,019 in the city instead of 13 (A12). Do not present the two-reporter condition as a pure gain in safety.

## A6. Threat model and data description (Sections III and VI)

### Vehicles, traces and model versions (second review, point 8)

Add at the start of Section VI:

```latex
\textbf{Terms.} A \emph{vehicle} is one physical participant, identified by its
sender identity in the dataset. All scenario files replay the same traffic, so
the same vehicle occurs in up to 16 files: 15 attacks and the benign file. A
\emph{trace} is one vehicle in one scenario file. It is an attacker trace if the
vehicle attacks in that file. Detection and revocation rates count attacker
traces. False alarms of the classifier count honest traces. For the complete
pipeline we report honest \emph{vehicles}, and a vehicle counts as alerted or
revoked if this happens in at least one file. Sybil identities are not physical
vehicles and are always reported separately. Confidence intervals resample
vehicles, not traces, because the traces of one vehicle are not independent.
```

Add the table after the description of the data, with the sentence "Table~\ref{tab:versions} lists all trained models and where each is used."

```latex
\begin{table*}[t]
\caption{Model versions. All are gradient-boosted trees on the 85 window
features, except in V-Compare, which adds neural models. ``Separate'' map: built
from traffic that is in neither the training nor the test data.}
\label{tab:versions}
\centering\footnotesize
\begin{tabular}{@{}lp{5.6cm}p{3.6cm}cp{4.3cm}@{}}
\toprule
Name & Training data & Road map & Threshold & Used for \\
\midrule
V-Highway & Highway 2\,AM, predefined training partition, 5 seeds & separate, Highway 7\,AM & 0.995 & main highway results, fusion, baseline \\
V-Urban & Urban 2\,AM, predefined training partition, 5 seeds & separate, Urban 7\,AM & 0.975 & main urban results, fusion, baseline \\
V-Split & Highway 2\,AM training partition, 5 vehicle splits & separate, validation partition & 0.980 & supporting check, transfer to the simulator \\
V-Compare & same data, 3 splits, five model families & separate, validation partition & per model & model comparison \\
V-Pitfall & Highway 2\,AM with one deliberate mistake, 3 seeds & test partition, own vehicle excluded & 1\,\% false alarms & effect of dataset pitfalls \\
S-Nominal & simulator, nominal sensor noise & simulator & 0.665 & drift, model without noise training \\
S-Transfer & simulator, nominal and 1--4$\times$ noise (two models) & separate simulated traffic & 0.685, 0.891 & transfer table \\
S-Live & simulator, 10--310 vehicles, 1--10\,Hz, 1--4$\times$ noise & separate simulated traffic & 0.758 & prototype, load, drift, poisoning \\
\bottomrule
\multicolumn{5}{@{}l}{\scriptsize Thresholds of V-Highway, V-Urban and V-Split are those of the first seed or split.}
\end{tabular}
\end{table*}
```

Use these names throughout the paper instead of "the VeReMi model", "nominal-sensor model", "robust model" and "deployed model".

### Threat model, splits and road map

**Section III, add:**

```latex
We use a message rate of 1\,Hz because it is the rate of VeReMi NextGen, the
dataset of our main evaluation. CAMs may be sent at up to 10\,Hz. The prototype
supports 1--10\,Hz; this is evaluated on simulated traffic only
(Sec.~\ref{sec:load}).

In the prototype, the IDS sends its reports to the MA over plain HTTP and the
MA does not authenticate them. The security of the revocation policy therefore
rests on the assumption that the RSU and its link to the MA are trusted. A
compromised RSU could submit false reports and have honest vehicles revoked,
including through the two-reporter condition, because the reporter's name is
not verified. A deployment must sign reports with an RSU certificate and limit
the effect of any single RSU.

Revocation applies to one pseudonym certificate. A vehicle that holds other
valid certificates can continue under another pseudonym until the linkage
authorities revoke all of its certificates. The prototype does not implement
this step.
```

**Scope of the dataset (line 595).** Replace "We use the highway subset of VeReMi NextGen: 15 scenario files (benign traffic and 14 attack types)" with the setup paragraph in A12, followed by:

```latex
As a supporting check, and for the comparison of model families, we also split
the training partition of Highway 2\,AM by vehicle, using the benign traffic
and 14 of the 15 attack types (\texttt{constantSpeedOffset} is not included).
```

**Splits (line 612).** Add:

```latex
These five splits measure generalisation to unseen vehicles on the same road,
while the predefined test partitions measure it on another road. The training
partition contains 482 unique vehicles (excluding Sybil identities), and each
of our test splits contains about 100 of them (90--112), which reappear in
every attack file. The 246 attacker traces of the first split come from 91
unique vehicles.
```

**Road map and thresholds (lines 385, 391 and 637).** The road map is now built from separate traffic, and the physics thresholds were checked on it. Replace "The road map is built from the benign file only." with the text below. It describes the map for our own five splits; the maps for the official partitions are described in A12.

```latex
For our own splits, the road map is built from separate traffic: the benign part of the dataset's
validation partition, which covers the same road in a later time window. The
two vehicles that also occur in our data are removed, which leaves 150 vehicles
and 6{,}919 messages. No training or test vehicle contributes to the map. The
map covers 98\,\% of the benign messages in our data. The physics thresholds
were first set on benign traffic of the training partition and then checked on
the same separate traffic (the limit of \texttt{position\_overlap} was chosen
later, on the training and validation partitions of both scenarios): no rule fires on more than 0.30\,\%
of its messages.
```

Also:

- Replace "Thresholds were calibrated on benign VeReMi traffic." (Section IV, L1) with "Thresholds were set on benign VeReMi traffic and checked on separate vehicles (Sec.~\ref{sec:method})."
- Delete the last sentence of the road-map subsection (line 385), "It holds no speed information, so it cannot leak the behaviour of particular vehicles into the features." A map without speeds can still leak positions, so separate traffic is the correct argument.
- In the same subsection (lines 367–375), remove the claim that the map exposes Sybil identities. Keep the constant position offset as the example.
- Remove the word "leakage-free" from the abstract, contributions and conclusion. "Vehicle-disjoint" is correct only for our own five splits, because the predefined partitions share vehicles.

## A7. The labelling error (line 622)

The paper counts every altered message with label 0 as an error. The dataset authors define label 0 as "legitimate, or changed by less than a significance threshold". For this attack their published generator uses a threshold of 1 m/s. We compared the messages again:

| Altered messages in `suddenConstantSpeed` | Count | Correct label? |
|---|---|---|
| Labelled malicious | 741 | Yes |
| Labelled benign, speed changed by at most 1 m/s | 666 | Yes, by the dataset's definition |
| Labelled benign, claimed speed more than 1 m/s **above** the true speed | 665 | **No** |

The generator tests `true speed − claimed speed > 1` without an absolute value, so it misses every case where the frozen speed is too high. Replace the paragraph "A labelling error." with:

```latex
\textbf{A labelling error.} Because attack files replay the benign traffic,
each can be compared row by row with the benign file. VeReMi NextGen labels a
message malicious only if the change exceeds a significance
threshold~\cite{veremi_nextgen}. In \texttt{suddenConstantSpeed} the published
generator applies a threshold of 1\,m/s to the true speed minus the frozen
speed, without taking the absolute value. As a result, 665 messages whose
claimed speed is more than 1\,m/s too high are labelled benign, against 741
altered messages labelled malicious. Fifteen vehicles send such messages
without having a single message labelled malicious. Each table states whether it
uses the official or the corrected labels.
```

Add this table in Section VII, after Table III (`tab:perattack`), with the sentence "Table~\ref{tab:labels} shows that correcting the labels hardly changes detection, but removes three of the four false revocations." "Corrected" counts those vehicles as attackers.

```latex
\begin{table}[t]
\caption{Effect of correcting the labels of \texttt{suddenConstantSpeed}
on the full pipeline (split~0, Sybil attackers excluded).}
\label{tab:labels}
\centering\footnotesize
\begin{tabular}{@{}lcc@{}}
\toprule
 & Official & Corrected \\
\midrule
Attackers detected         & 219/246 (89.0\,\%) & 222/250 (88.8\,\%) \\
Attackers revoked          & 185/246 (75.2\,\%) & 188/250 (75.2\,\%) \\
Honest traces alerted$^\dagger$ & 59/1{,}209 (4.9\,\%) & 56/1{,}205 (4.6\,\%) \\
Honest vehicles revoked$^\dagger$ & 4 of 97 & 1 of 97 \\
\bottomrule
\multicolumn{3}{@{}l}{\scriptsize $^\dagger$ honest vehicles of all scenarios, including the Sybil file.}
\end{tabular}
\end{table}
```

Two other places repeat the old numbers:

- Contribution 2, "25 vehicles labelled benign are in fact attacking": already replaced in A3.
- "False alarms" paragraph (line 767): `suddenConstantSpeed` is now 6.8 % (6 of 88 vehicles) and falls to **3.6 %** (3 of 84) with corrected labels. The Sybil scenario is at 8.2 %. The sentence "elevated in two scenarios only" no longer holds: the others are between 3.6 % and 5.9 %.

## A8. Results on VeReMi NextGen (Section VII)

This section covers our own five splits and the model comparison. Present the official partitions (A12) first, and these results after them as a supporting check.

**Table II (line 677).** The old table includes Sybil ghosts (3,706 of the 3,952 attackers in split 0). Replace the vehicle-level half with the first column:

| Vehicle level, non-Sybil (5 splits, mean ± std) | **New result** (map from separate traffic) | No road map |
|---|---|---|
| Detection rate | **85.3 ± 2.4 %** | 79.6 ± 3.2 % |
| False-alarm rate | **2.0 ± 1.5 %** | 1.3 ± 1.0 % |
| AUC | **0.962 ± 0.012** | 0.921 ± 0.012 |
| Sybil identities detected | **94.8 ± 2.1 %** | 95.7 ± 2.2 % |

New message-level half (these values include Sybil messages, so say so in the caption): F1 0.872 ± 0.018, precision 0.988 ± 0.009, recall 0.781 ± 0.031, ROC-AUC 0.973 ± 0.008, MCC 0.852 ± 0.018, specificity 0.997 ± 0.002.

**Confidence intervals.** 95 % intervals for the non-Sybil detection rate, from a bootstrap over vehicles (5,000 resamples):

| Split | Detection rate | 95 % interval | False-alarm rate | Unique test vehicles |
|---|---|---|---|---|
| 0 | 87.8 % | 83.0–92.2 % | 4.6 % | 97 |
| 1 | 80.7 % | 76.2–85.4 % | 1.3 % | 109 |
| 2 | 85.3 % | 80.9–89.6 % | 1.6 % | 90 |
| 3 | 86.2 % | 81.7–90.3 % | 0.1 % | 112 |
| 4 | 86.3 % | 81.3–90.8 % | 2.4 % | 94 |

**Text under Table II (line 697).** Replace "it detects 91.3 % of attacker traces while alerting on 1.1 % of benign ones, close to the 1 % target" with "it detects 85.3 % of non-Sybil attacker traces while alerting on 2.0 % of benign ones, above the 1 % target, and between 0.1 % and 4.6 % depending on the split".

In the list of most important features, use: mean acceleration consistency, lane-direction deviation from the road map (mean and last value), last displacement, mean speed consistency and mean heading consistency.

**Table III (line 712), new values.** All columns change slightly.

| Attack | ML alone | Rules: detected | Rules: revoked | Rules + ML: detected | Rules + ML: revoked | Time to revoke | n |
|---|---|---|---|---|---|---|---|
| randomPositionOffset | 100.0 % | 100.0 % | 15 | 100.0 % | 18 | 12.0 s | 19 |
| reversedHeading | 100.0 % | 100.0 % | 16 | 100.0 % | 17 | 11.0 s | 19 |
| zeroSpeedReport | 100.0 % | 95.8 % | 15 | 100.0 % | 23 | 12.0 s | 24 |
| randomSpeedOffset | 100.0 % | 100.0 % | 12 | 100.0 % | 15 | 12.0 s | 17 |
| dosAttack | 100.0 % | 100.0 % | 12 | 100.0 % | 15 | 10.2 s | 17 |
| accelerationMultiplication | 98.2 % | 85.0 % | 8 | 100.0 % | 19 | 12.0 s | 20 |
| feignedBraking | 99.3 % | 79.3 % | 14 | 100.0 % | 25 | 12.0 s | 29 |
| constantPositionOffset | 72.1 % | 0.0 % | 0 | 82.6 % | 12 | 28.5 s | 23 |
| dataReplay | 87.3 % | 94.1 % | 10 | 94.1 % | 13 | 15.0 s | 17 |
| suddenStop | 92.0 % | 64.3 % | 0 | 100.0 % | 9 | 22.0 s | 14 |
| suddenConstantSpeed | 79.8 % | 77.8 % | 3 | 88.9 % | 6 | 37.5 s | 9 |
| positionMirroring | 65.0 % | 8.0 % | 0 | 64.0 % | 13 | 22.0 s | 25 |
| timeDelayAttack | 3.9 % | 0.0 % | 0 | 7.7 % | 0 | – | 13 |
| **All except Sybil** | 85.3 % | 68.7 % | 105 (42.7 %) | **89.0 %** | **185 (75.2 %)** | 12.0 s | 246 |
| Sybil ghosts | 94.8 % | 0.0 % | – | 96.5 % | – | – | 3,706 |
| Honest traces alerted | – | 1.4 % (17/1,209) | – | 4.9 % (59/1,209) | – | – | – |
| Honest vehicles revoked, official labels | – | 1 of 97 | – | 4 of 97 | – | – | – |
| Honest vehicles revoked, corrected labels | – | 0 of 97 | – | 1 of 97 | – | – | – |

95 % intervals for the non-Sybil row: detected 84.6–93.0 %, revoked 68.1–81.4 %. Rules only: 62.6–74.3 % and 35.2–49.8 %. Delete the old footnote §.

**"Contribution of each layer" (line 751).** The numbers become: detection 68.7 % to 89.0 %, honest traces alerted 1.4 % to 4.9 % (3.5 points more, not 0.2), revocation 42.7 % to 75.2 %, median time 24.0 s to 12.0 s.

**"No honest vehicle is revoked (goal G1)" (line 767).** Replace with:

```latex
Goal G1 is not fully met. With corrected labels (Table~\ref{tab:labels}), one
honest vehicle of the 97 in this test split is revoked (1.0\,\%, exact 95\,\%
interval 0.03--5.6\,\%). A single glitch in its
reported motion triggers the physics checks, and the same glitch stays in the
classifier's 20-message window, so both layers report it and the MA counts two
layers. The two layers are therefore not independent evidence. With the rules
alone, no honest vehicle is revoked.
```

**New subsection: "Choice of the revocation rule".** Place it after the ablation of the road map. The MA still uses the current rule; the table compares alternatives on recorded alerts.

```latex
To test the revocation rule on more vehicles, we cross-fitted the classifier:
in five vehicle-disjoint folds, each of the 482 vehicles is scored by a model
that never saw it. With the current rule, the pipeline detects 85.9\,\% and
revokes 69.9\,\% (95\,\% interval 66.8--72.9\,\%) of the non-Sybil attacker
traces, and none of the 482 honest vehicles is revoked (exact 95\,\% interval
0--0.8\,\%). This result depends on the model and its threshold: the split-0
model revokes one honest vehicle, and lowering all thresholds to 0.90 revokes
four. Table~\ref{tab:rules} compares other rules. Requiring physics evidence in
two reports lowers revocation to 65.9\,\% and does not prevent the false
revocation of the split-0 model. Under sensor drift the current rule revokes one
of 1{,}271 honest vehicles; the rules that require physics evidence twice revoke
none, but also fewer attackers. No rule is best on every criterion.
```

```latex
\begin{table}[t]
\caption{Revocation rules. VeReMi: cross-fitted models, corrected labels, Sybil
excluded; no rule revokes an honest vehicle there. Drift: simulated road after
sensor degradation, three traffic seeds, deployed model with adaptation.}
\label{tab:rules}
\centering\footnotesize
\begin{tabular}{@{}lccc@{}}
\toprule
 & VeReMi & \multicolumn{2}{c}{Drift} \\
\cmidrule(lr){3-4}
Rule & attackers & honest & attackers \\
 & revoked & revoked & revoked \\
\midrule
Two layers, or 3 reports (current) & 69.9\,\% & 1/1{,}271 & 86/93 \\
Physics twice$^\ast$, or 3 reports & 65.9\,\% & 0/1{,}271 & 83/93 \\
Physics twice$^\ast$, or 4 reports & 60.4\,\% & 0/1{,}271 & 76/93 \\
Two layers only                    & 64.6\,\% & 1/1{,}271 & 83/93 \\
Physics twice$^\ast$ only          & 56.1\,\% & 0/1{,}271 & 71/93 \\
\bottomrule
\multicolumn{4}{@{}l}{$^\ast$Two layers, with physics or cryptographic evidence in two reports.}
\end{tabular}
\end{table}
```

Notes for the editor:

- The 75.2 % in Table III comes from one split of 97 test vehicles. The 69.9 % comes from all 482 vehicles and is the more reliable estimate. Give both and say which is which.
- Without adaptation, the drift columns are the same.
- "Two layers only" almost stops revoking constant position offsets (46.9 % to 4.2 %), because only the classifier sees them.

In Section III, change goal G1 from "never revoke the certificate of an honest vehicle" to "avoid revoking the certificates of honest vehicles".

**The median time to revocation is 12.0 s, not 5.5 s** (rules only: 24.0 s, not 17.5 or 18.5 s). The old evaluation used the time of the first evidence in a report instead of the time the report was sent, which can be up to 10 s later. Only times change: no detection, alert or revocation count is affected (checked for every vehicle). Replace 5.5 s at lines 75, 739 (Table III), 757 and 1176, and 18.5 s at line 757. State that it is the median over scenarios of each scenario's median, measured from the vehicle's first message; the slowest scenario has a median of 37.5 s. The live times in Table VI were always measured correctly.

**Undetected attack (line 774).** `timeDelayAttack` is undetected in VeReMi but detected in the prototype, which reads as a contradiction. Replace the paragraph with:

```latex
\textbf{Undetected attack.} \texttt{timeDelayAttack} remains undetected on
VeReMi NextGen. The dataset adds the same delay of 2--4\,s to the send time and
the receive time of every message, so the messages stay mutually consistent and
show no additional latency. The prototype's \texttt{timeDelay} attack is easier
to detect: the vehicle switches to 5\,s old states in the middle of its trip
while stamping them with the current time, and this raises position-jump,
heading and speed evidence. The prototype result therefore does not show that
constant delays can be detected.
```

**Road-map claims (lines 758–764).** Replace the paragraph that starts "The classifier is decisive precisely where the lie is self-consistent" with:

```latex
The classifier adds most where no kinematic check can see the lie:
\texttt{constantPositionOffset} (0\,\% $\to$ 82.6\,\%),
\texttt{positionMirroring} (8\,\% $\to$ 64\,\%) and Sybil ghosts (0\,\% $\to$
96.5\,\%). Only the first of these depends on the road map
(Table~\ref{tab:map}).
```

**Ablation subsection (lines 785–793).** Replace the text of "Ablation: source of the road map" with:

```latex
Table~\ref{tab:map} shows the effect of the road map. Without it, the
classifier detects 0.9\,\% of constant position offsets; with a map from
separate traffic it detects 72.1\,\%. On these splits the map does not help for
other attacks: position mirroring (66.9\,\% without, 65.0\,\% with), Sybil
identities (95.7\,\% and 94.8\,\%), \texttt{suddenStop} (96.4\,\% and
92.0\,\%) and \texttt{dataReplay} (92.4\,\% and 87.3\,\%) are detected about
as often without it, and the false-alarm rate is 1.3\,\% without and 2.0\,\%
with the map.
```

```latex
\begin{table}[t]
\caption{Effect of the road map on the classifier (non-Sybil vehicles,
5 splits, mean $\pm$ std).}
\label{tab:map}
\centering\footnotesize
\begin{tabular}{@{}lccc@{}}
\toprule
Road map & Detected & False alarms & AUC \\
\midrule
None                      & $79.6\pm3.2$\,\% & $1.3\pm1.0$\,\% & $0.921\pm0.012$ \\
Separate traffic (used)   & $85.3\pm2.4$\,\% & $2.0\pm1.5$\,\% & $0.962\pm0.012$ \\
\bottomrule
\end{tabular}
\end{table}
```

The old numbers for a map from training vehicles only (73.4 % detection, 5.4 % false alarms) include Sybil ghosts. Do not put them in this table.

**Table IV, model comparison (line 796), new values.** All models were retrained with the road map from separate traffic, on the same 3 splits.

| Model | Veh. AUC | Attackers | Sybil | Train | ms/msg |
|---|---|---|---|---|---|
| ST-GAT | 0.961 ± 0.018 | 72.1 ± 16.5 % | 68.9 ± 38.0 % | 239 s | 3.4 |
| LightGBM | 0.960 ± 0.013 | 79.2 ± 10.5 % | 90.1 ± 7.0 % | 6 s | 1.6 |
| XGBoost | 0.960 ± 0.012 | 77.7 ± 5.3 % | 83.6 ± 16.6 % | 9 s | 0.48 |
| ST-GAT w/o graph | 0.956 ± 0.019 | 75.3 ± 7.1 % | 83.6 ± 9.2 % | 188 s | 2.4 |
| GRU | 0.955 ± 0.019 | 61.8 ± 21.4 % | 3.9 ± 3.9 % | 36 s | 1.7 |
| Mamba + window | 0.955 ± 0.016 | 71.7 ± 16.4 % | 64.5 ± 42.7 % | 398 s | 2.5 |
| Mamba | 0.949 ± 0.018 | 41.4 ± 14.4 % | 14.7 ± 7.5 % | 430 s | 2.4 |

The attackers column (77.7 % for XGBoost) differs from Table II (85.3 %) because this table uses 3 splits and fixes false alarms at 1 %, while Table II uses 5 splits and the deployed threshold (2.0 % false alarms on average).

**Text under Table IV (from line 846).** Replace the two paragraphs that start "The boosted trees are best or tied" and "Mamba is worse than XGBoost" with:

```latex
ST-GAT and the two boosted-tree models have practically the same vehicle AUC
(0.960--0.961), and no model is best on every metric of
Table~\ref{tab:models}. At the 1\,\% false-alarm operating point, the trees
have the highest mean detection of attackers: LightGBM 79.2\,\% and XGBoost
77.7\,\%, against 72.1\,\% for ST-GAT. XGBoost also has the smallest spread of
attacker detection across splits and the lowest latency. XGBoost trains
4--46$\times$ and LightGBM 6--69$\times$ faster than the neural models. With
three splits, these accuracy differences are not significant.

The graph stream of ST-GAT raises the AUC slightly on all three splits
($+0.004$ on average), but at the 1\,\% operating point the model without it
detects more attackers on average (75.3\,\%). Mamba has a lower AUC than
XGBoost on all three splits. Giving it the engineered window features raises
its attacker detection from 41.4\,\% to 71.7\,\%, which suggests that much of
the detection power lies in the features rather than in the sequence model. We
deploy XGBoost for its low latency, its stability across splits and its
gain-based feature importance, which keeps the ML evidence explainable.
```

Also delete the sentence "A single-split screen of further models ranked a random forest … below the boosted trees (0.971)." That screen used the old road map and was not repeated.

In the abstract, introduction and conclusion, use "competitive with" instead of "match or outperform" and "remain the best choice".

## A9. Related work and references

**Section II, new text.** Replace the paragraphs "SCMS and misbehaviour handling", "Misbehaviour detection", "Drift and safe adaptation" and "Positioning" (lines 209–257) with the text below. Keep the paragraph "Pitfalls of ML in security" as it is.

```latex
\textbf{SCMS and revocation.} In the
SCMS~\cite{whyte2013scms,brecht2018scms,ieee16092}, a pseudonym certificate
authority (PCA) issues short-lived certificates, linkage authorities allow
revocation without exposing a vehicle's identity, and the MA collects reports
and publishes a certificate revocation list (CRL). ETSI specifies the
misbehaviour reporting service, including the report format and the classes of
detector observations a report can carry~\cite{etsi103759}. It gives example
detectors only for information, and leaves the decision to revoke to the MA.
Raya et al.~\cite{raya2007eviction} contain misbehaving nodes locally before
they are evicted. Hasrouny et al.~\cite{hasrouny2019revocation} connect
trust-based detection in vehicles with an MA and regional CRLs. Later work
improves the revocation step itself: Khodaei and
Papadimitratos~\cite{khodaei2021crl} distribute CRLs efficiently, and
Scopelliti et al.~\cite{scopelliti2024revocation} let a trusted element in the
vehicle revoke its own credentials within a proven time bound. These two assume
that the decision to revoke has already been made.

\textbf{Misbehaviour detection.} Detectors range from plausibility checks on
single messages to consistency checks over a vehicle's history and
neighbourhood~\cite{vanderheijden2019survey,lone2026survey}.
VeReMi~\cite{vanderheijden2018veremi}, its
extension~\cite{kamel2020veremi}, built with
F2MD~\cite{kamel2020f2md}, and VeReMi NextGen~\cite{veremi_nextgen} made them
comparable. CaTch~\cite{kamel2019catch} combines plausibility checks with the
claimed sensor confidence. Learned detectors now
dominate~\cite{boualouache2023survey}. Recent examples use graph attention with
recurrent networks~\cite{zhang2026gatbilstm}, a transformer trained on benign
trajectories only~\cite{kalogiannis2026pampos}, and message classification
combined with long-term trust~\cite{shamaeian2026trust}. RSUs are a natural
place for such detectors: Haydari and Yilmaz~\cite{haydari2022rsu} detect false
data and denial of service there, and Sedar et al.~\cite{sedar2022rl} classify
messages at the RSU with reinforcement learning.

\textbf{Adaptation.} Traffic, sensors and attacks change over
time~\cite{gama2014drift,lu2019drift}. Wei et al.~\cite{wei2025sustainable}
update a vehicular intrusion detector incrementally without forgetting old
attacks, Khan et al.~\cite{khan2026meta} adapt to new conditions from few
examples, and Sedar et al.~\cite{sedar2025transfer} transfer knowledge between
RSUs while guarding against poisoned sources. These methods change the model.
Because unlabelled traffic can be poisoned~\cite{biggio2012poisoning}, we change
only a bounded threshold and the weight of the classifier's evidence.

\textbf{Research gap.} Table~\ref{tab:related} compares this work with the
studies above. Work on revocation largely takes the detection result as given,
and work on detection mostly stops at a score or an alert. What is missing is
an evaluation of the whole chain that reports how many attackers lose their
certificate, how fast, and how many honest vehicles lose theirs. We provide
this on the predefined partitions of a public dataset and in a running
prototype.
```

```latex
\begin{table*}[t]
\caption{Related work. ``--'': not described. Results are not compared, because
datasets, attacks and evaluation levels differ.}
\label{tab:related}
\centering\footnotesize
\begin{tabular}{@{}lp{4.9cm}p{4.0cm}p{2.9cm}p{2.7cm}@{}}
\toprule
Work & Approach & Evaluation data & Revocation & Run-time adaptation \\
\midrule
Raya et al.\ 2007~\cite{raya2007eviction} & local containment and eviction of nodes & analysis and simulation & yes & -- \\
Hasrouny et al.\ 2019~\cite{hasrouny2019revocation} & trust evaluation in vehicles, MA & simulation & yes, regional CRL & trust values \\
Kamel et al.\ 2019~\cite{kamel2019catch} & plausibility checks with sensor confidence & simulation & -- & -- \\
Sedar et al.\ 2022~\cite{sedar2022rl} & reinforcement learning at the RSU & public dataset & -- & -- \\
Haydari and Yilmaz 2022~\cite{haydari2022rsu} & online detection at the RSU & simulator and real traffic data & -- (mitigation) & -- \\
Scopelliti et al.\ 2024~\cite{scopelliti2024revocation} & self-revocation by a trusted element & formal proof, virtual 5G edge & yes, no detector & -- \\
Wei et al.\ 2025~\cite{wei2025sustainable} & incremental learning & CICIDS2017, TON\_IoT, VeReMi & -- & model updates \\
Sedar et al.\ 2025~\cite{sedar2025transfer} & knowledge transfer between RSUs & public dataset & -- & model transfer \\
Khan et al.\ 2026~\cite{khan2026meta} & meta-learning with small adapters & VeReMi & -- & few-shot tuning \\
Kalogiannis et al.\ 2026~\cite{kalogiannis2026pampos} & transformer trained on benign traffic & VeReMi++ & -- & -- \\
Shamaeian and Pesch 2026~\cite{shamaeian2026trust} & classifier and trust aggregation & VeReMi & -- & trust values \\
Zhang et al.\ 2026~\cite{zhang2026gatbilstm} & graph attention, BiLSTM, bagged trees & VeReMi NextGen, 3 attacks & -- & -- \\
\textbf{This work} & certificate, physics and ML evidence with fusion & VeReMi NextGen, 15 attacks; live prototype & yes, by the MA, measured end to end & bounded threshold and ML weight \\
\bottomrule
\end{tabular}
\end{table*}
```

**Before submission, an author must open these papers.** For the 13 works added here we checked the publisher record and read the abstract, not the full text. They are `brecht2018scms`, `raya2007eviction`, `hasrouny2019revocation`, `khodaei2021crl`, `scopelliti2024revocation`, `sedar2022rl`, `haydari2022rsu`, `wei2025sustainable`, `sedar2025transfer`, `khan2026meta`, `kalogiannis2026pampos`, `shamaeian2026trust` and `lone2026survey`. Confirm each "--" in the table in particular.

New bibliography entries (from the publishers' registry records):

```bibtex
@article{brecht2018scms,
  title   = {A Security Credential Management System for {V2X} Communications},
  author  = {Brecht, Benedikt and Therriault, Dean and Weimerskirch, Andr{\'e} and Whyte, William and Kumar, Virendra and Hehn, Thorsten and Goudy, Roy},
  journal = {IEEE Transactions on Intelligent Transportation Systems},
  volume  = {19}, number = {12}, pages = {3850--3871}, year = {2018},
  doi     = {10.1109/TITS.2018.2797529}
}
@article{raya2007eviction,
  title   = {Eviction of Misbehaving and Faulty Nodes in Vehicular Networks},
  author  = {Raya, Maxim and Papadimitratos, Panagiotis and Aad, Imad and Jungels, Daniel and Hubaux, Jean-Pierre},
  journal = {IEEE Journal on Selected Areas in Communications},
  volume  = {25}, number = {8}, pages = {1557--1568}, year = {2007},
  doi     = {10.1109/JSAC.2007.071006}
}
@article{hasrouny2019revocation,
  title   = {Misbehavior Detection and Efficient Revocation within {VANET}},
  author  = {Hasrouny, Hamssa and Samhat, Abed Ellatif and Bassil, Carole and Laouiti, Anis},
  journal = {Journal of Information Security and Applications},
  volume  = {46}, pages = {193--209}, year = {2019},
  doi     = {10.1016/j.jisa.2019.03.001}
}
@article{khodaei2021crl,
  title   = {Scalable \& Resilient Vehicle-Centric Certificate Revocation List Distribution in Vehicular Communication Systems},
  author  = {Khodaei, Mohammad and Papadimitratos, Panos},
  journal = {IEEE Transactions on Mobile Computing},
  volume  = {20}, number = {7}, pages = {2473--2489}, year = {2021},
  doi     = {10.1109/TMC.2020.2981887}
}
@inproceedings{scopelliti2024revocation,
  title     = {Efficient and Timely Revocation of {V2X} Credentials},
  author    = {Scopelliti, Gianluca and Baumann, Christoph and Alder, Fritz and Truyen, Eddy and M{\"u}hlberg, Jan Tobias},
  booktitle = {Proc. Network and Distributed System Security Symposium (NDSS)},
  year      = {2024},
  doi       = {10.14722/ndss.2024.24017}
}
@inproceedings{sedar2022rl,
  title     = {Reinforcement Learning Based Misbehavior Detection in Vehicular Networks},
  author    = {Sedar, Roshan and Kalalas, Charalampos and V{\'a}zquez-Gallego, Francisco and Alonso-Zarate, Jesus},
  booktitle = {Proc. IEEE International Conference on Communications (ICC)},
  pages     = {3550--3555}, year = {2022},
  doi       = {10.1109/ICC45855.2022.9838796}
}
@article{haydari2022rsu,
  title   = {{RSU}-Based Online Intrusion Detection and Mitigation for {VANET}},
  author  = {Haydari, Ammar and Yilmaz, Yasin},
  journal = {Sensors},
  volume  = {22}, number = {19}, pages = {7612}, year = {2022},
  doi     = {10.3390/s22197612}
}
@article{wei2025sustainable,
  title   = {Sustainable Learning-Based Intrusion Detection System for {VANETs}},
  author  = {Wei, Lu and Yang, Jie and Jin, Hulin and Cui, Jie and Li, Jiaxin and He, Debiao},
  journal = {IEEE Transactions on Intelligent Transportation Systems},
  volume  = {26}, number = {7}, pages = {10080--10091}, year = {2025},
  doi     = {10.1109/TITS.2025.3562226}
}
@article{sedar2025transfer,
  title   = {Knowledge Transfer for Collaborative Misbehavior Detection in Untrusted Vehicular Environments},
  author  = {Sedar, Roshan and Kalalas, Charalampos and Dini, Paolo and V{\'a}zquez-Gallego, Francisco and Alonso-Zarate, Jesus and Alonso, Luis},
  journal = {IEEE Transactions on Vehicular Technology},
  volume  = {74}, number = {1}, pages = {425--440}, year = {2025},
  doi     = {10.1109/TVT.2024.3461837}
}
@article{khan2026meta,
  title   = {An Efficient Intrusion Detection System Using Domain-Aware Meta-Learning with Adapter-Based Few-Shot Adaptation in Vehicular Ad-Hoc Networks ({VANETs})},
  author  = {Khan, Abuzar and Junaid, Ahmad and Husnain, Ghassan and Alzahrani, Khalid J. and Alkahtani, Hend Khalid},
  journal = {IET Intelligent Transport Systems},
  volume  = {20}, number = {1}, pages = {e70182}, year = {2026},
  doi     = {10.1049/itr2.70182}
}
@inproceedings{kalogiannis2026pampos,
  title     = {{PAMPOS}: Causal Transformer-based Trajectory Prediction for Attack-Agnostic Misbehavior Detection in {V2X} Networks},
  author    = {Kalogiannis, Konstantinos and Hussain, Ahmed Mohamed and Papadimitratos, Panos},
  booktitle = {Proc. ACM Workshop on Wireless Security and Machine Learning (WiseML)},
  pages     = {37--42}, year = {2026},
  doi       = {10.1145/3811880.3815104}
}
@inproceedings{shamaeian2026trust,
  title     = {Machine Learning based Hybrid Trust Framework for Misbehaviour Detection in Vehicular Communication Networks},
  author    = {Shamaeian, Nasrin and Pesch, Dirk},
  booktitle = {2026 IEEE Vehicular Networking Conference (VNC)},
  pages     = {1--8}, year = {2026},
  doi       = {10.1109/VNC69225.2026.11629106}
}
@article{lone2026survey,
  title   = {Machine Learning to Secure Wheels: A Survey of Misbehavior Detection for the Next-Generation of Connected and Autonomous Vehicles},
  author  = {Lone, Aadil Hussain and Nasir, Ali Arshad and Khan, Muhammad Khurram and Al-Shaikhi, Ali A. and Mohandes, Mohamed and Salim, Mahmoud M. and Da Costa, Daniel B.},
  journal = {IEEE Open Journal of the Communications Society},
  volume  = {7}, pages = {3379--3418}, year = {2026},
  doi     = {10.1109/OJCOMS.2026.3679935}
}
```

There is also a public PI-TAN repository on VeReMi NextGen, but it cites no peer-reviewed paper, so it should not be used as a published baseline.

**Bibliography.** Replace the `veremi_nextgen` entry (publisher record checked) and add the new one:

```bibtex
@inproceedings{veremi_nextgen,
  title     = {{VeReMi NextGen}: A Dataset for Evaluating Misbehavior Detection Systems in {VANETs}},
  author    = {Hermann, Artur and Remmers, Jan-Niklas and Eisermann, Dennis and Erb, Benjamin and Kargl, Frank},
  booktitle = {2026 IEEE Vehicular Networking Conference (VNC)},
  pages     = {1--8},
  year      = {2026},
  doi       = {10.1109/VNC69225.2026.11629123}
}

@article{zhang2026gatbilstm,
  title   = {Communication-aware dynamic graph learning for {V2X} misbehavior detection using {GAT}--{BiLSTM} and bagged trees},
  author  = {Zhang, Yuee and Wang, Ping and Wang, Xinyu and Zheng, Xiao},
  journal = {PLOS ONE},
  volume  = {21},
  pages   = {e0362960},
  year    = {2026},
  doi     = {10.1371/journal.pone.0362960}
}
```

**All other references were checked on 25 Dec 2026** against publisher, registry or index records. Apart from the changes below, every existing entry is correct. Make these changes in `refs_paper2.bib`:

- `boualouache2023survey`: the pages are correct (vol. 25, no. 2, pp. 1128–1172). Delete the `note` line.
- `etsi103759`: a newer version exists (V2.2.1, January 2026; V2.1.1 is January 2023). Replace the entry.
- `ieee16092`: the 2022 edition is superseded by IEEE Std 1609.2-2025 (published May 2026). Replace the entry.
- `gu2023mamba`: now published at COLM 2024. Replace the entry.
- `arp2022dos` and `ke2017lightgbm`: add the missing pages, `3971--3988` and `3146--3154`.
- `pqascms2026` (Paper 1): published. The title is shorter than in our entry, and the author order was wrong. Replace the entry.
- Delete the comment at the top of the file about `TODO-verify`.

```bibtex
@inproceedings{pqascms2026,
  title     = {A Post-Quantum Aware {SCMS} for {V2X} Communications Using Selective Cryptographic Methodology},
  author    = {Fikry, Ahmed and Diab, Ebrahim Ramadan and Mohamed, Mazen and Atef, Mostafa Mohamed and Elfiky, Kareem Kamel and Mohamed, Ahmed Saber and ElSagheer, Samir A.},
  booktitle = {2026 International Conference on Advancements in Smart, Secure and Intelligent Computing (ASSIC)},
  pages     = {1--6},
  year      = {2026},
  doi       = {10.1109/ASSIC70037.2026.11717405}
}

@misc{etsi103759,
  title        = {Intelligent Transport Systems ({ITS}); Security; Misbehaviour Reporting Service; Release 2},
  howpublished = {ETSI TS 103 759 V2.2.1},
  month        = jan,
  year         = {2026}
}

@misc{ieee16092,
  title        = {{IEEE} Standard for Wireless Access in Vehicular Environments---Security Services for Application and Management Messages},
  howpublished = {IEEE Std 1609.2-2025},
  year         = {2026}
}

@inproceedings{gu2023mamba,
  title     = {Mamba: Linear-Time Sequence Modeling with Selective State Spaces},
  author    = {Gu, Albert and Dao, Tri},
  booktitle = {Proc. Conference on Language Modeling (COLM)},
  year      = {2024}
}
```

The corrected sentence about ETSI (lines 217–219) is part of the new Section II text above.

After these changes no `TODO-verify` note remains.

## A10. Prototype (Section VIII)

**Review point 12 is now done.** The simulator has the two missing attacks, all attacks were run with and without the classifier on the **same** current simulator, with 10 honest vehicles instead of 2, and every run was repeated six times. Sources: `ids/experiments/results/e2e/table/summary.json` (live) and `ids/experiments/results/attack_table.json` (simulated time); scripts `ids/experiments/e2e_table.py` and `attack_table.py`. Delete all earlier Table VI values, including the footnote on the replay attack and the note about the straight-road simulator.

### Table VI, new version (live)

```latex
\begin{table}[t]
\caption{Live end-to-end runs on the published SCMS~\cite{pqascms2026} (local
processes; ten honest vehicles and one attacker; six runs per attack and
detector, two per lane). Revoked runs, and seconds from the first false message
to the first alert, to revocation by the MA, and to the IDS flagging the revoked
certificate (CRL hit): medians, with the range for revocation.}
\label{tab:e2e}
\centering\footnotesize
\setlength{\tabcolsep}{3pt}
\resizebox{\columnwidth}{!}{%
\begin{tabular}{@{}lcccc|cc@{}}
\toprule
 & \multicolumn{4}{c|}{Rules + ML (deployed)} & \multicolumn{2}{c}{Rules only} \\
Attack & \shortstack{runs\\revoked} & alert & revoked & CRL hit & \shortstack{runs\\revoked} & revoked \\
\midrule
sybil & 6 & 0.0 & 0.6 (0.2--0.8) & 8.3 & 6 & 1.4 (1.2--2.0) \\
randomSpeedOffset & 6 & 0.0 & 10.3 (10.0--11.5) & 19.4 & 6 & 21.5 (21.1--21.6) \\
dos & 6 & 0.0 & 10.3 (10.2--11.2) & 18.9 & 6 & 20.5 (20.2--21.6) \\
constPosOffset & 6 & 0.0 & 10.4 (10.2--11.4) & 19.1 & 0 & --- \\
constSpeedOffset & 6 & 0.1 & 10.6 (10.2--11.4) & 19.6 & 6 & 21.1 (21.0--21.6) \\
replay & 6 & 0.0 & 10.6 (10.0--11.7) & 19.1 & 6 & 21.3 (20.0--22.2) \\
randomPosOffset & 6 & 0.0 & 10.7 (10.2--11.4) & 19.4 & 6 & 21.2 (20.4--22.3) \\
accelMultiplication & 6 & 0.1 & 10.9 (10.1--11.6) & 19.4 & 6 & 25.2 (21.6--31.5) \\
feignedBraking & 6 & 0.0 & 10.9 (10.2--11.6) & 19.4 & 6 & 22.8 (21.5--23.4) \\
timeDelay & 6 & 0.0 & 11.1 (10.2--11.6) & 19.4 & 3 & 31.0 (21.0--31.8) \\
reversedHeading & 6 & 0.0 & 11.1 (10.3--11.3) & 19.4 & 6 & 22.4 (21.0--23.5) \\
suddenStop & 6 & 0.0 & 11.2 (10.4--11.5) & 18.8 & 0 & --- \\
zeroSpeed & 6 & 0.0 & 11.4 (10.0--11.8) & 19.1 & 6 & 22.2 (20.2--23.2) \\
suddenConstantSpeed & 6 & 2.4 & 13.4 (12.3--16.8) & 18.9 & 6 & 32.8 (31.1--35.4) \\
positionMirroring & 4 & 12.0 & 33.7 (20.4--41.3) & 39.3 & 0 & --- \\
tamper (forgery) & 0 & 0.2 & --- & --- & 0 & --- \\
\bottomrule
\end{tabular}}
\end{table}
```

No honest vehicle was revoked in any of the 192 runs. One was alerted once, in a rules-only run with `suddenStop`.

**Text (line 976).** Replace "With the deployed model, all 14 attacks are handled correctly … revoked within 0.1 s … With rules only, two self-consistent attacks are never revoked and revocation takes about twice as long" with:

```latex
With the deployed model, 88 of the 90 runs with an insider attack lead to
revocation, and the forger is always alerted but, correctly, never revoked (goal
G3). For 12 of the 15 insider attacks the certificate is revoked
10.0--11.8\,s after the attack starts, once two reports have reached the MA.
There are three exceptions. Sybil ghosts share the attacker's certificate, so several alerts
arrive at once and it is revoked within 0.8\,s. Sudden constant speed takes
12.3--16.8\,s, because the false speed becomes noticeable only as the vehicle
slows down. Position mirroring is revoked in four of six runs, after
20.4--41.3\,s. It is missed in the innermost lane, where the mirrored
position is only 3.5\,m from the true one, less than one 5\,m cell of the road
map. The deployed classifier was not trained on the last two attacks.

Without the classifier, 69 of the 90 runs lead to revocation. Constant
position offset, sudden stop and position mirroring are never revoked, time
delay in three of six runs, and for most other attacks revocation takes about
twice as long.
```

In the abstract and conclusion, use the wording given in A2 and A11.

### Many attackers per attack (simulated time)

The same detector and MA rule, on 25 minutes of traffic per attack with about 30 vehicles on the road, 1 Hz and nominal sensors. A quarter of the vehicles attack. Attackers that stay at least 60 s are counted. This table is optional for the paper; the text below is not.

| Attack | Attackers | Revoked, rules + ML | Median time | Revoked, rules only | Median time | Honest revoked, rules + ML |
|---|---|---|---|---|---|---|
| sybil | 78 | 78 | 0 s | 78 | 1 s | 0 of 320 |
| randomSpeedOffset | 74 | 74 | 10 s | 74 | 20 s | 0 of 270 |
| dos | 90 | 90 | 10 s | 90 | 20 s | 0 of 275 |
| constPosOffset | 101 | 101 | 10 s | 0 | – | 0 of 296 |
| constSpeedOffset | 94 | 94 | 10 s | 94 | 20 s | 0 of 254 |
| replay | 80 | 80 | 10 s | 80 | 20 s | 0 of 301 |
| randomPosOffset | 100 | 100 | 10 s | 100 | 20 s | 0 of 267 |
| accelMultiplication | 80 | 80 | 10 s | 80 | 24 s | 0 of 273 |
| feignedBraking | 86 | 86 | 10 s | 86 | 21 s | 0 of 283 |
| timeDelay | 94 | 94 | 10 s | 1 | 50 s | 0 of 285 |
| reversedHeading | 83 | 83 | 10 s | 83 | 21 s | 0 of 284 |
| suddenStop | 71 | 71 | 10 s | 2 | 48 s | 0 of 284 |
| zeroSpeed | 85 | 85 | 10 s | 85 | 20 s | 0 of 293 |
| suddenConstantSpeed | 78 | 78 | 10 s | 75 | 30 s | 0 of 287 |
| positionMirroring | 80 | 51 | 20 s | 0 | – | 0 of 265 |
| **All** | **1,274** | **1,245** | | **928** | | **0 of 4,237** |

All 29 missed attackers mirror their position in the innermost lane; the 51 in the other two lanes are all revoked. No honest vehicle is revoked, with or without the classifier; 6 are alerted with the classifier. The CRL is part of this simulation: the IDS receives it every 10 s, as in the live system.

Add after the text above:

```latex
In simulated time, with 71--101 attackers per attack and a quarter of all vehicles
attacking, the deployed system revokes 1{,}245 of 1{,}274 attackers, against 928
without the classifier, and none of 4{,}237 honest vehicles.
```

### Fix: revoked vehicles no longer count as neighbours

A time-delay or replay attacker claims a position that can lie right beside an honest vehicle. The IDS then found both suspicious, and attackers that kept transmitting after their revocation could get the honest vehicle revoked too. The IDS now ignores the position of a revoked vehicle when it judges other vehicles. It still checks and reports the revoked vehicle itself.

| Honest vehicles revoked (rules + ML) | Before | After |
|---|---|---|
| The two attacks in the table above | 10 of 586 | 0 of 586 |
| Same attacks, three new sets of traffic | 47 of 1,719 | 0 of 1,719 |

All 567 attackers in the new traffic are revoked in both cases. Source: `ids/experiments/results/revoked_neighbours/`. Add to the description of the CRL check in Section IV:

```latex
Once a certificate is on the CRL, the position it claims is no longer used when
other vehicles are judged, so a revoked attacker cannot raise evidence against the
vehicles beside it.
```

**Table VI does not change.** Its runs were made just before this fix, which acts only after a revocation. The time-delay, replay and Sybil attacks were run live again with the fix, six times each with the classifier: all 18 attackers were revoked within the same time ranges (10.0–11.5 s, Sybil 0.2–0.8 s), and no honest vehicle was alerted. The VeReMi results are also unchanged, because no certificate is revoked during those replays.

### Latency

Replace "2.9--6.5\,ms" with "1.9--3.1\,ms" and the 99th percentile "33--37\,ms" with "22--29\,ms". These values come from an earlier set of runs of the same detector, one test at a time with two honest vehicles, because the runs of Table VI shared the computer with five others. The Docker run was made before the corrections of the detector and was not repeated.

**Attack sets (line 883).** Replace "Any vehicle can run one of 14 attacks that mirror VeReMi NextGen, plus message tampering" with:

```latex
Any vehicle can run one of 16 attacks: insider attacks modelled on all 15
attack types of VeReMi NextGen, and message tampering by an outsider. The
implementations differ in detail from those of the dataset.
```

**Table V, simulated road (line 894), new values.** The simulator road map now comes from a separate hour of traffic with other vehicles. The VeReMi model is the retrained one of Table II.

| Detector | Sensors | Attackers revoked | Honest alerted | Honest revoked |
|---|---|---|---|---|
| Rules only (all vehicles) | nominal | 61.9 % | 0.0 % | 0 |
| VeReMi model + sim. map (all) | nominal | 85.0 % | 0.4 % | 0 |
| VeReMi model + sim. map | nominal | 82.8 % | 0.0 % | 0 |
| Model trained on sim. | nominal | 99.5 % | 0.1 % | 0 |
| Model trained on sim., robust | nominal | 98.5 % | 0.0 % | 0 |
| Model trained on sim. | 1–4× noise | 100 % | 80.4 % | 665/932 |
| Model trained on sim., robust | 1–4× noise | 98.5 % | 1.4 % | 0 |

Changes in the text under Table V:

- Replace "it raises revocations on simulator traffic from 63.7 % (rules only) to 85.6 %, without alerting a single honest vehicle; constant position offsets go from 0 to 108 of 109 revoked" with "it raises revocations on simulator traffic from 61.9 % (rules only) to 85.0 %. It alerts on 17 of 4,282 honest traces (5 of 430 vehicles) and revokes none; constant position offsets go from 0 to 100 of 109 revoked".
- Add: "The corrected `position_overlap` check misses some simulated Sybil identities that lie 2.2 m apart: with the rules only, 371 of 436 Sybil identities (attacker included) are detected, against 425 with the earlier check. The models trained on simulator traffic still detect all of them."
- Replace "652 of 932 honest vehicles would be revoked" with "665 of 932 honest traces (65 of 92 vehicles) would be revoked". The 932 are traces: each vehicle appears in several scenarios.
- Add: "The road map is built from a separate hour of simulated traffic. The deployed model of Tables VI and VII is a later model, trained on denser traffic and higher message rates (Sec.~\ref{sec:load}); its road map also comes from separate traffic." Put the before/after table of A16 next to Table V, because the "robust" rows of Table V are not the deployed model any more.

**Local processes and Docker.** State these facts, and replace "In a containerised prototype" with "In a prototype" throughout:

- The runs in Table VI ran as local processes.
- One attack (`suddenStop`) was run in the complete Docker deployment, before the check in A5 was corrected, for 7.5 minutes.
- The rules-only column now comes from the same simulator and the same vehicles as the other columns.

**Scalability.** A load test has now been run. Use the text and table in A15.

## A11. Adaptation, discussion, conclusion (Sections IX–XI)

### Section IX

- **Table VII, sensor drift and poisoning subsections, near-threshold paragraph:** all replaced by the ten-run results in **A14**.
- **Shadow promotion** was not repeated. Add "in a single run" to its first sentence.
- **Shadow promotion (line 1107):** change "enters service without risk" to "enters service with reduced risk".

### Section X, Discussion (second review, point 9)

Replace the **whole section** (lines 1109–1163) with the text below. It explains and limits the results but does not give them again. Results stay in Sections VII to IX. This text already contains the shorter near-threshold paragraph, so the longer one in A14 is no longer needed.

```latex
\section{Discussion and Limitations}
\label{sec:discussion}

\textbf{What the system cannot see.} A delayed message with truthful content
passes every content check; exposing it needs physical evidence such as time of
flight. Attackers that report mutually consistent false positions defeat the
neighbour checks. Reports from several RSUs could help against them, but only if
the RSUs observe different broadcasts (Sec.~\ref{sec:arch}).

\textbf{The price of few false revocations.} Fusion gives up revocations of
attackers to protect honest vehicles. This trade-off depends on traffic: urban
traffic, with intersections and lane changes, still produces false revocations,
and thresholds calibrated on urban training data hardly reduced them. Better
checks for turning vehicles are more promising than further tuning. An operator
who wants fewer false revocations in urban traffic can require strong evidence, at
the cost shown in Table~\ref{tab:fusion}.

\textbf{Dependence on the road map.} The map must come from earlier traffic on
the same road. The classifier relies on it, and where the map is incomplete its
scores are less reliable. With a map from another time of day, the classifier
detects fewer attackers than with a map from the traffic of the same recording,
which is not available in practice. Results also vary more between training runs
on the highway than in urban traffic. A deployment should therefore collect
traffic over different times of day before it relies on the classifier.

\textbf{False evidence against neighbours.} A vehicle that claims a position
beside an honest one also raises evidence against that vehicle. The IDS ignores
revoked vehicles for this purpose, but until the attacker is revoked and the CRL
has been refreshed, the evidence counts. We did not test an attacker that
deliberately follows a chosen victim.

\textbf{Limits of adaptation.} Adaptation is a safeguard for models that meet
sensor noise they were not trained for; varied training data made it unnecessary
for the deployed model. Attackers that keep their scores just below the
threshold can push it to its bound. An attack designed to score between the
trained threshold and the bound would benefit more, and we did not test one.
With fewer than 30 vehicles in range, adaptation stays inactive.

\textbf{Simulation.} VeReMi NextGen and our prototype traffic are both
simulated, and the deployed model is trained on the simulator in which it is
tested. We therefore base the detection claims on VeReMi NextGen and use the
simulator only for integration, timing, load and adaptation. The dataset
scenarios have low density and 1\,Hz messages; dense VeReMi traffic remains to be
evaluated. The baseline comparison and the threshold and transfer tests use one
trained model per scenario.

\textbf{Credentials.} The Dilithium2 key of a DENM travels with the message and
is not bound to the pseudonym certificate, so its signature proves integrity but
not identity. Evidence restarts when a vehicle changes its pseudonym. Linking
pseudonyms is the task of the MA and the linkage authorities, and doing so for
evidence without harming privacy is an open problem.
```

### Section XI, Conclusion (second review, point 10)

Replace the **whole section** (lines 1166–1188), including the future-work paragraph:

```latex
\section{Conclusion}
\label{sec:conclusion}
Signatures authenticate the sender of a V2X message; they cannot make its
content truthful. We presented a detection system for an SCMS that combines
certificate, physics and machine-learning evidence and leaves revocation to the
MA. On the predefined low-density test partitions of VeReMi NextGen, it revokes
64.0\,\% of the non-Sybil attackers on the highway and 80.5\,\% in urban traffic,
averaged over five training runs. It revokes at most one of 476 honest highway
vehicles and on average 13 of 1{,}019 urban ones.
Evidence fusion is what keeps these numbers low. In the prototype, 88 of 90 live
insider runs lead to revocation, usually 10--12\,s after the attack starts, and
one laptop handles 200 vehicles at up to 10\,Hz, but not 400.

The main limitations are that all data are simulated, that constant message
delays remain undetected, that honest vehicles can still be revoked in urban
traffic, and that a road map of the same road is needed. Run-time adaptation is
only a limited safeguard: training with varied sensor noise achieved more. Future
work includes dense and real traffic, several cooperating RSUs, physical-layer
evidence against delays, and Dilithium keys bound to certificates.
```

---

## A12. Official test partitions and urban traffic

These are the main results of Section VII; the older 5-split results (Table II) are a supporting check.

**New on 26 Dec 2026 (second review, point 8).** Two things changed, and all numbers in this section are new:

1. **The road map now comes from separate traffic.** Before, it was built from other vehicles of the test partition itself. Now it comes from another recording of the same roads: the benign files of Highway 7 AM and Urban 7 AM. No vehicle is in both recordings.
2. **The physics thresholds were calibrated for urban traffic** on the urban training and validation partitions. This made practically no difference.

**The numbers are lower than before, and this is the honest result.** The old map described the test traffic more closely than a real deployment could. Do not mix old and new numbers.

| | Old map (test partition) | New map (separate traffic) |
|---|---|---|
| Highway, classifier detects / false alarms | 86.4 ± 0.8 % / 1.3 ± 0.4 % | 75.5 ± 3.2 % / 0.6 ± 0.1 % |
| Urban, classifier detects / false alarms | 90.5 ± 0.2 % / 1.6 ± 0.2 % | 87.9 ± 0.4 % / 1.9 ± 0.3 % |
| Highway, pipeline revokes / honest vehicles revoked | 70.4 % / 0 (1 run) | 64.0 ± 2.1 % / 0 or 1 (5 runs) |
| Urban, pipeline revokes / honest vehicles revoked | 83.7 % / 10 (1 run) | 80.5 ± 0.5 % / 13 (5 runs) |

On the highway, the ranking of vehicles hardly changed (AUC 0.959 against 0.960). The threshold learned from the training data is stricter (0.995 against 0.968 for the first seed), so fewer attackers and fewer honest vehicles are flagged. This table is background for the authors, not for the paper.

Sources: `ids/experiments/results/official_split/separate_map/separate/` (`summary.md`: run 0 and the classifier; `pipeline_seeds.json`: the pipeline over five runs); scripts `ids/experiments/separate_map.py` and `pipeline_seeds.py`.

**Setup to state in Section VI:**

```latex
We train on the predefined training partition, tune on the validation
partition and report results on the test partition, for two low-density
scenarios: Highway 2\,AM and Urban 2\,AM, each with all 15 attack types. The test
partitions cover other roads than the training partitions. They are not
vehicle-disjoint: of the 476 highway and 1{,}019 urban test vehicles, 267 and
470 also occur in the training or validation partition. We therefore also
report results for the 209 and 549 test vehicles that occur in neither.
Each broadcast is counted once, identified by its sender and send time.

The road maps come from separate traffic: the benign recordings of the same
roads at 7\,AM (86{,}774 messages of 1{,}104 vehicles on the highway, 140{,}930
of 1{,}024 in the city). No vehicle occurs in both recordings. The maps cover
99.5\,\% and 98.6\,\% of the benign test messages.

The physics thresholds for the highway are those set on its training traffic.
For urban traffic we compared them with four sets at which each rule fires on at
most 0.3, 0.1, 0.03 or 0.01\,\% of the benign urban messages, on the training and
validation partitions only. Of the sets that revoke at most one percentage point
fewer attackers than the highway thresholds, we took the one that revokes the
fewest honest vehicles. It limits the prediction error to 17.8\,m (highway:
20\,m), the speed error to 5.6\,m/s (5\,m/s) and the heading error to 52.7$^\circ$
(45$^\circ$); the acceleration limit stays at 3\,m/s$^2$. The test partitions had
been used to evaluate earlier versions of the system, so they are not entirely
unseen by the authors, but no threshold or map was chosen on them.
```

**Say this openly.** The acceleration limit was held at 3 m/s² by hand: the first calibration would have lowered it, and we added this lower limit after seeing that result. Add to the text if a reviewer asks how the sets were built: "The acceleration limit was not allowed to fall below its highway value; this restriction was added after a first calibration on the same partitions."

**Classifier, vehicle level, Sybil excluded, official labels** (label `tab:official`):

| Test | Vehicles | Attacker traces | Detected | False alarms | AUC | Sybil detected |
|---|---|---|---|---|---|---|
| Highway, all, 5 training seeds | 476 | 1,262 | **75.5 ± 3.2 %** | 0.6 ± 0.1 % | 0.959 ± 0.001 | 49.3 ± 17.2 % |
| Highway, unseen vehicles, 5 seeds | 209 | 548 | 76.7 ± 3.9 % | 1.3 ± 0.2 % | 0.957 ± 0.001 | – |
| Highway, no road map (1 run) | 476 | 1,262 | 80.6 % (78.5–82.6) | 3.2 % (1.8–4.9) | 0.915 | 91.5 % |
| Urban, all, 5 training seeds | 1,019 | 2,709 | **87.9 ± 0.4 %** | 1.9 ± 0.3 % | 0.958 ± 0.001 | 98.7 ± 0.2 % |
| Urban, unseen vehicles, 5 seeds | 549 | 1,481 | 86.1 ± 0.4 % | 2.2 ± 0.4 % | 0.952 ± 0.001 | – |
| Urban, no road map (1 run) | 1,019 | 2,709 | 83.0 % (81.7–84.3) | 1.9 % (1.2–2.8) | 0.929 | 96.0 % |
| Urban, tested with the **highway** model (1 run) | 1,019 | 2,709 | 88.2 % (86.9–89.4) | 7.6 % (6.0–9.2) | 0.946 | 83.1 % |

± is the standard deviation over training seeds; intervals in brackets are a bootstrap over vehicles. The standard deviation shows only the effect of retraining. For training seed 0, the 95 % interval for detection is 77.7–82.2 % on the highway and 87.2–89.5 % in the city.

With corrected labels, the 5-seed averages are:

| Test | Detected | False alarms |
|---|---|---|
| Highway, all | 74.3 ± 3.1 % | 0.6 ± 0.1 % |
| Highway, unseen vehicles | 76.1 ± 3.8 % | 1.3 ± 0.2 % |
| Urban, all | 85.4 ± 0.5 % | 1.9 ± 0.3 % |
| Urban, unseen vehicles | 84.0 ± 0.4 % | 2.1 ± 0.3 % |

**Complete pipeline (5 training runs, Sybil excluded)** (label `tab:pipeline`). Mean ± standard deviation over the runs; brackets give the lowest and highest run. Urban rows use the urban thresholds:

| Test | Labels | Detected | Revoked | Honest vehicles alerted | Honest vehicles revoked |
|---|---|---|---|---|---|
| Highway | official | 84.2 ± 1.6 % | 64.2 ± 2.2 % | 49 (48–50) of 476 | 11 (every run) of 476 |
| Highway | corrected | **84.1 ± 1.6 %** | **64.0 ± 2.1 %** | 34 (33–35) of 476 | **0.6** (0–1) of 476 |
| Highway, unseen vehicles | corrected | 84.5 ± 2.1 % | 67.6 ± 2.5 % | 28 (27–29) of 209 | 0.6 (0–1) of 209 |
| Highway, rules only (no training) | corrected | 67.1 % | 40.6 % | 31 of 476 | 0 of 476 |
| Urban | official | 89.0 ± 0.4 % | 82.6 ± 0.5 % | 151 (145–158) of 1,019 | 24 (21–27) of 1,019 |
| Urban | corrected | **87.9 ± 0.4 %** | **80.5 ± 0.5 %** | 109 (103–117) of 1,019 | **13** (11–16) of 1,019 |
| Urban, unseen vehicles | corrected | 86.2 ± 0.3 % | 77.6 ± 0.5 % | 51 (48–53) of 549 | 7 (6–9) of 549 |
| Urban, rules only (no training) | corrected | 67.8 % | 51.5 % | 75 of 1,019 | 4 of 1,019 |

**Two comparisons were run with training run 0 only** (corrected labels). Compare them with run 0 of the main system, not with the mean:

| Urban, run 0 | Detected | Revoked | Honest vehicles alerted | Honest vehicles revoked |
|---|---|---|---|---|
| Main system | 88.4 % | 81.0 % | 117/1,019 | 12/1,019 |
| Highway thresholds | 88.5 % | 81.1 % | 119/1,019 | 14/1,019 |
| Highway model and thresholds | 89.8 % | 80.1 % | 158/1,019 | 36/1,019 |

"Honest vehicles" counts a vehicle if it is alerted or revoked in at least one of the 16 files. Every run used the same messages, road map and thresholds; only the trained classifier differs. The earlier version of this section used run 0 only, which is the best of the five for attackers (highway: 86.4 % detected and 66.4 % revoked). The means replace it.

- **Uncertainty from the choice of vehicles is larger than from training.** In the single runs, the 95 % intervals for revocation lie between 58.3 and 69.4 % on the highway and between 78.3 and 82.6 % in the city.
- **The same vehicles are revoked again and again.** On the highway it is one vehicle, in three of the five runs. In the city, 11 vehicles are revoked in every run and 17 in at least one.
- The median time to revocation is 17.0 s on the highway and 17.6 s in the city.

"Corrected" counts the `suddenConstantSpeed` vehicles that changed their speed by more than 1 m/s but are never labelled as attackers (22 on the highway, 86 in the city).

**Per attack, complete pipeline, corrected labels (detected / revoked)** (label `tab:officialattack`):

| Attack | Highway | Urban |
|---|---|---|
| accelerationMultiplication | 87.3 / 66.7 % | 99.9 / 96.1 % |
| constantPositionOffset | 82.3 / 49.9 % | 60.2 / 35.2 % |
| constantSpeedOffset | 97.7 / 70.9 % | 99.5 / 96.6 % |
| dataReplay | 97.9 / 69.3 % | 99.5 / 96.1 % |
| dosAttack | 100 / 91.8 % | 100 / 97.0 % |
| feignedBraking | 96.6 / 81.3 % | 99.5 / 96.8 % |
| positionMirroring | 45.5 / 23.0 % | 96.1 / 88.0 % |
| randomPositionOffset | 100 / 85.1 % | 100 / 96.6 % |
| randomSpeedOffset | 100 / 90.5 % | 100 / 95.1 % |
| reversedHeading | 100 / 94.5 % | 100 / 98.5 % |
| suddenConstantSpeed | 78.6 / 50.7 % | 65.7 / 33.4 % |
| suddenStop | 82.9 / 26.4 % | 99.1 / 90.3 % |
| timeDelayAttack | 6.3 / 0.0 % | 7.3 / 0.5 % |
| zeroSpeedReport | 100 / 88.2 % | 100 / 98.0 % |
| Sybil identities (detected only) | 49.3 ± 17.2 % | 98.7 ± 0.2 % |

Means of five training runs. On the highway, constant position offsets vary most between runs (72.6–92.6 % detected, 33.7–67.4 % revoked).

**Text for Section VII** (first results, before Table II):

```latex
Table~\ref{tab:official} evaluates the classifier alone on the predefined test
partitions. It detects $75.5\pm3.2$\,\% of the non-Sybil attackers on the highway
at $0.6\pm0.1$\,\% false alarms and $87.9\pm0.4$\,\% in urban traffic at
$1.9\pm0.3$\,\%, over five training seeds. Vehicles that never occur in the
training or validation data give similar results. Without a road map, the highway
model raises 3.2\,\% false alarms and the AUC falls from 0.959 to 0.915. Its
detection of Sybil identities varies strongly between training seeds
($49.3\pm17.2$\,\%), whereas the urban model detects almost all of them.

Table~\ref{tab:pipeline} gives the complete pipeline, also over five training
runs. The physics rules add detections that the classifier misses and do not
depend on training, so the system detects $84.1\pm1.6$\,\% on the highway and
$87.9\pm0.4$\,\% in urban traffic, and revokes $64.0\pm2.1$\,\% and
$80.5\pm0.5$\,\%. On the highway, one honest vehicle is revoked in three of the
five runs and none in the other two. In urban traffic, 13 of 1{,}019 honest
vehicles are revoked on average (11--16), five to seven of them even in the file
without any attack. Calibrating the thresholds on urban traffic hardly changes
this: in the first run, 14 vehicles are revoked with the highway thresholds and
12 with the urban ones. Training on urban traffic matters more, because the
highway model causes 36 false revocations there.
Table~\ref{tab:officialattack} shows that most attacks are detected almost
completely. The exceptions are constant delays, position mirroring on the
highway, constant position offsets and sudden constant speed.
```

**What the text must also say:**

- **Do not claim that the road map raises detection on the highway.** With the map, the classifier detects no more attackers (80.0 % in run 0 and 75.5 % on average, against 80.6 %), but at far fewer false alarms (0.6 % against 3.2 %). In the city it raises detection from 83.0 % to 88.3 %. Constant position offsets need it on both roads: the classifier finds 1.1 % on the highway and 2.0 % in the city without a map, and 92.6 % and 65.0 % with it (run 0).
- **The highway model does not transfer well to the city any more:** 7.6 % false alarms against 2.1 %, and 36 false revocations against 14 at the same thresholds.
- **High density is not evaluated.** We used only the benign part of the dense 7 AM scenarios, for the maps. State this as a limitation.

---

## A13. The missing experiments (first review, point 9)

**Updated on 26 Dec 2026** with the road map from separate traffic and the urban thresholds (A12). The pitfall study at the end was not repeated; see the note there.

Three experiments on the official partitions: the system without fusion, the effect of each dataset pitfall, and a published detector on the same data. Sources: `pipeline_seeds.json` (fusion) and `catch_<road>.json` in `ids/experiments/results/official_split/separate_map/separate/`, and `pitfalls.json` (highway) in `ids/experiments/results/official_split/highway/`.

### Ablation: evidence fusion

Same traffic, same evidence, same revocation rule at the MA. Only the step that turns evidence into reports differs. Corrected labels, Sybil excluded, mean of five training runs (± standard deviation). The first row is the main system of A12. The rules do not depend on training.

| | Highway: attackers revoked | Highway: honest alerted / revoked, of 476 | Urban: attackers revoked | Urban: honest alerted / revoked, of 1,019 |
|---|---|---|---|---|
| **Fusion (used)** | 64.0 ± 2.1 % | 34 / 0.6 | 80.5 ± 0.5 % | 109 / 13 |
| Strong evidence only, nothing combined | 47.2 ± 2.7 % | 3 / 0.6 | 76.5 ± 0.5 % | 48 / 0 |
| No weighting: any single hit raises the alert | 64.9 ± 1.9 % | 80 / 12 | 81.5 ± 0.5 % | 391 / 93 |
| No fusion: every hit is a report | 80.6 ± 2.1 % | 80 / 31 | 86.7 ± 0.4 % | 391 / 162 |
| Rules only, with fusion | 40.6 % | 31 / 0 | 51.5 % | 75 / 4 |
| Rules only, no fusion | 63.2 % | 77 / 29 | 65.9 % | 375 / 148 |

Add to Section VII, directly after the official-partition results (A12), with the first four rows as a table (label `tab:fusion`):

```latex
\textbf{Ablation: evidence fusion.} Table~\ref{tab:fusion} gives the same
evidence and the same revocation rule to four ways of forming reports, over five
training runs. If every piece of evidence is reported on its own, the MA revokes
more attackers (80.6\,\% on the highway and 86.7\,\% in urban traffic), and
faster, but also about 31 of 476 and 162 of 1{,}019 honest vehicles, against 0.6
and 13 with fusion. If one weak observation is enough for an alert, revocation
of attackers hardly changes (64.9\,\% and 81.5\,\%), while 12 and 93 honest
vehicles are revoked. The weighting therefore prevents false revocations at
almost no cost. Combining weak evidence also has a price: with strong evidence
only, no honest urban vehicle is revoked, but 16.8 percentage points fewer
attackers are revoked on the highway and 4.0 fewer in urban traffic.
```

**Be open about the second row.** In every run, all false revocations in the city need weak evidence. The single one on the highway does not: it also occurs with strong evidence only. "Strong evidence only" looks safer there, but it nearly switches off the physics rules (2.6 % of highway attackers detected by the rules alone, instead of 67.1 %), so the system would depend on the classifier. We saw this on the test partition, so we did not change the system because of it.

### A published baseline: CaTch

CaTch (Kamel et al., WCNC 2019) is the detector the dataset authors use in their own paper. We re-implemented their published code and used the parameters they publish for these two scenarios. **The re-implementation reproduces their published results:** for all 30 combinations of road and attack, the F1 score agrees within 0.001, and no count (true or false positives or negatives) differs by more than 5 messages on the highway and 31 in the city.

Both detectors are then scored on the same messages (each broadcast once, 15 attack files, official labels). **This comparison uses training run 0 only**, which is the best of the five (highway classifier: 80.0 % against 75.5 % on average). Say so in the caption. The distance to CaTch is much larger than this difference.

| Message level | Highway: F1 | Highway: mean F1 over attacks | Highway: false positives | Urban: F1 | Urban: mean F1 over attacks | Urban: false positives |
|---|---|---|---|---|---|---|
| CaTch | 0.462 | 0.405 | 12.0 % | 0.491 | 0.427 | 2.7 % |
| Ours, deployed threshold | 0.795 | 0.680 | 0.1 % | 0.917 | 0.829 | < 0.1 % |
| Ours, threshold tuned for F1 on validation | 0.923 | 0.853 | 1.4 % | 0.937 | 0.872 | 0.4 % |

CaTch decides per message and has no vehicle decision. We gave it one: the share of a vehicle's messages that are flagged, with a threshold that alerts on at most 1 % of honest validation vehicles.

| Vehicle level, Sybil excluded | Highway: detected (95 % CI) | Highway: false alarms | Highway: AUC | Urban: detected (95 % CI) | Urban: false alarms | Urban: AUC |
|---|---|---|---|---|---|---|
| CaTch, share of flagged messages | 35.3 % (32.3–38.2) | 5.8 % | 0.732 | 28.9 % (27.3–30.7) | 0.3 % | 0.791 |
| Ours (classifier alone) | 80.0 % (77.7–82.2) | 0.6 % | 0.959 | 88.3 % (87.2–89.5) | 2.1 % | 0.958 |

F1 per attack at message level, "ours" with the threshold tuned for F1:

| Attack | Highway: CaTch | Highway: ours | Urban: CaTch | Urban: ours |
|---|---|---|---|---|
| accelerationMultiplication | 0.12 | 0.92 | 0.05 | 0.97 |
| constantPositionOffset | 0.64 | 0.93 | 0.83 | 0.68 |
| constantSpeedOffset | 0.55 | 0.97 | 0.65 | 0.99 |
| dataReplay | 0.28 | 0.89 | 0.27 | 0.95 |
| dosAttack | 0.53 | 0.99 | 0.37 | 1.00 |
| feignedBraking | 0.07 | 0.93 | 0.03 | 0.97 |
| positionMirroring | 0.18 | 0.67 | 0.24 | 0.78 |
| randomPositionOffset | 0.79 | 0.97 | 0.94 | 0.99 |
| randomSpeedOffset | 0.69 | 0.96 | 0.79 | 0.99 |
| reversedHeading | 0.52 | 0.97 | 0.62 | 0.99 |
| suddenConstantSpeed | 0.26 | 0.70 | 0.32 | 0.80 |
| suddenStop | 0.16 | 0.89 | 0.03 | 0.97 |
| timeDelayAttack | 0.13 | 0.04 | 0.05 | 0.01 |
| trafficCongestionSybil | 0.39 | 0.99 | 0.29 | 1.00 |
| zeroSpeedReport | 0.77 | 0.97 | 0.91 | 0.99 |

Add to Section VII, before the model comparison:

```latex
\textbf{Published baseline.} We compare with CaTch~\cite{kamel2019catch}, the
detector used by the authors of VeReMi NextGen~\cite{veremi_nextgen}. We
re-implemented their published code and used their published parameters for the
two scenarios; the result reproduces their F1 score for every attack within
0.001. On the same messages, CaTch reaches an F1 of 0.46 on the highway and
0.49 in urban traffic, and our classifier 0.92 and 0.94 when its threshold is
also tuned for F1. CaTch has no vehicle-level decision. If a vehicle is flagged
by its share of suspicious messages, with the threshold set to 1\,\% false
alarms on the validation partition, CaTch detects 35.3\,\% and 28.9\,\% of the
non-Sybil attackers, and our classifier 80.0\,\% and 88.3\,\%. CaTch is better on
urban constant position offsets (F1 0.83 against 0.68), because it receives
the true distance to the road edge, which our detector does not use. Neither
detects \texttt{timeDelayAttack}.
```

What the text must also say:

- CaTch uses no training data beyond its 12 thresholds, and does not need a road map learned from traffic. It gets the receiver's own position and the true distance to the road edge from the dataset instead.
- The vehicle decision for CaTch is ours, not its authors'. A second one (the vehicle's most suspicious message) detects more, 75.4 % and 65.5 %, but alerts on 37.9 % and 11.2 % of honest vehicles, and no threshold on it reaches 1 %.
- CaTch normally sees only what one vehicle receives. Giving it the merged stream that our detector sees changes little (F1 0.465 and 0.494).
- With our **deployed** threshold, which is set for few false alarms per vehicle, CaTch has the higher F1 on urban constant position offsets (0.83 against 0.20) and on `timeDelayAttack`, where both are close to zero.

In Table IV, do not add CaTch as another model: that table uses our own splits.

Bibliography entry (checked against the publisher's registry record):

```bibtex
@inproceedings{kamel2019catch,
  title     = {{CaTch}: A Confidence Range Tolerant Misbehavior Detection Approach},
  author    = {Kamel, Joseph and Kaiser, Arnaud and Ben Jemaa, Ines and Cincilla, Pierpaolo and Urien, Pascal},
  booktitle = {2019 IEEE Wireless Communications and Networking Conference (WCNC)},
  pages     = {1--8},
  year      = {2019},
  doi       = {10.1109/WCNC.2019.8885740}
}
```

### The effect of each dataset pitfall

Each variant makes one mistake and keeps the rest of our protocol (Highway 2 AM, official partitions, 3 training seeds). "Reported" is what the authors of the mistake would see on their own test data. "Actual" is the same model on the official test partition, with each broadcast counted once and the per-message labels. Detection is for non-Sybil attackers at 1 % false alarms on the test vehicles, so it does not match A12, which uses the deployed threshold.

**Not repeated with the new road map.** This study still uses a map built from other vehicles of the test partition, in every row. The comparison between the rows is therefore fair, but the absolute values are higher than those of A12. Say so in the caption: "All rows use a road map from other vehicles of the test partition; compare the rows with each other only."

| Mistake | Reported: F1 | Reported: message AUC | Reported: detection | Actual: message AUC | Actual: detection |
|---|---|---|---|---|---|
| None (our protocol) | 0.910 | 0.967 | 86.3 ± 0.5 % | 0.967 | 86.3 ± 0.5 % |
| Shared vehicles: random split of messages | **0.978** | **0.999** | **98.6 ± 0.2 %** | 0.968 | 88.3 ± 0.9 % |
| Shared vehicles: random split of (file, vehicle) pairs | 0.944 | 0.968 | 91.9 ± 0.3 % | 0.966 | 82.6 ± 2.5 % |
| Labels: file name as label, no class weights | **0.970** | 0.620 | 8.3 ± 7.2 % | 0.938 | 42.1 ± 36.2 % |
| Labels: file name as label, our class weights | 0.461 | 0.619 | 11.8 ± 2.4 % | 0.936 | 59.8 ± 12.3 % |
| Duplicates kept | 0.875 | 0.952 | 79.2 ± 2.0 % | 0.964 | 76.7 ± 5.0 % |
| Wrong units (radians, seconds) | 0.446 | 0.699 | 20.6 ± 11.3 % | 0.699 | 20.6 ± 11.3 % |
| All four, no class weights | **0.970** | 0.538 | 9.3 ± 1.3 % | 0.661 | 17.7 ± 2.6 % |

**This corrects a claim in the paper.** The text says that all pitfalls inflate results. Only two of them do:

- **Shared vehicles** inflate every metric: 98.6 % detection is reported and 88.3 % is real.
- **File names as labels** give F1 0.970, but a detector that always answers "attack" gets exactly the same 0.970, because 94 % of the messages lie in attack files. The AUC of 0.62 shows that the model has learned almost nothing about those labels.
- **Duplicates and wrong units** do the opposite: they make the detector worse, and the reported numbers show it.

In item 1 of the list in Section VI, replace "Without this step, both the calibration of the physics thresholds and the data split are distorted." with "Without this step, detection at 1\,\% false alarms falls from 86.3\,\% to 76.7\,\%." Then add after the list:

```latex
Table~\ref{tab:pitfalls} measures each pitfall on Highway 2\,AM. Two of them
inflate results. If messages are split at random, so that the same vehicles
occur in training and test data, 98.6\,\% of non-Sybil attackers appear to be
detected at 1\,\% false alarms, while the same model detects 88.3\,\% on the
official test partition. If the file name is used as the label, F1 reaches
0.97, which is also the score of a detector that always reports an attack; its
AUC on those labels is only 0.62. The other two do not inflate results but
damage the detector: keeping duplicates lowers its detection from 86.3\,\% to
76.7\,\%, and wrong units lower it to 20.6\,\%.
```

Put the table above in Section VI with the label `tab:pitfalls`. In the introduction, change "that inflate results when ignored" to "that distort results when ignored".

State the limits: one road, 3 seeds, one model type (XGBoost), and mistakes that we introduced on purpose into our own pipeline. They do not show what any published paper did.

---

## A14. Stronger attackers, gradual drift and repeated runs (review point 10)

Every scenario was run on **ten independent traffic runs** of 90 minutes, with the fixed threshold ("static") and with adaptation, on identical traffic. All runs were repeated with the current detector (A16). Source: `ids/experiments/results/adaptation/trials.json`; script `ids/experiments/adaptation_trials.py`.

**What changed in the message of this section.** The new deployed model hardly needs the adaptation: after severe sensor degradation it revokes 5 of 4,259 honest vehicles, with or without adaptation. The benefit of adaptation is now shown only for a model that was not trained for sensor noise. The paper must say this. The earlier "977 to 151" belongs to the previous deployed model and must not be used.

### Table VII, new version

Sums over the ten runs. Sudden: the sensors degrade at minute 30. Gradual: they degrade evenly from minute 30 to 60, and vehicles that enter after minute 60 are counted.

```latex
\begin{table}[t]
\caption{Sensor degradation, sums over ten simulated traffic runs: honest
vehicles alerted and revoked, and attackers revoked, for the static and the
adaptive IDS on identical traffic. Sudden: 4{,}259 honest and 299 attacker
vehicles. Gradual: 2{,}151 honest and 154 attacker vehicles that entered after
the 30\,min ramp. The nominal-sensor model was trained without sensor
variation; the deployed model with 1--4$\times$ sensor noise.}
\label{tab:adapt}
\centering\footnotesize
\setlength{\tabcolsep}{3.5pt}
\resizebox{\columnwidth}{!}{%
\begin{tabular}{@{}llccc@{}}
\toprule
Model, drift & IDS & \shortstack{Honest\\alerted} & \shortstack{Honest\\revoked} & \shortstack{Attackers\\revoked} \\
\midrule
\multicolumn{5}{@{}l}{\emph{Sudden}} \\
Nominal-sensor, moderate & static   & 85.7\,\% & 2{,}740 & 293 \\
                         & adaptive & 46.4\,\% & \textbf{555} & 277 \\
Deployed, moderate       & static   & 0.02\,\% & 0   & 280 \\
                         & adaptive & 0.02\,\% & 1   & 281 \\
Deployed, severe         & static   & 1.0\,\%  & 5   & 278 \\
                         & adaptive & 1.0\,\%  & 5   & 278 \\
\midrule
\multicolumn{5}{@{}l}{\emph{Gradual}} \\
Nominal-sensor, moderate & static   & 84.8\,\% & 1{,}354 & 151 \\
                         & adaptive & 39.4\,\% & \textbf{169} & 140 \\
Deployed, severe         & static   & 0.7\,\%  & 3   & 143 \\
                         & adaptive & 0.8\,\%  & 3   & 143 \\
\bottomrule
\end{tabular}}
\end{table}
```

"Moderate" and "severe" are the noise levels already defined in Section IX. Rename "Sim. model" to "nominal-sensor model" and "Robust model" to "deployed model" in this section.

**Fewer honest vehicles revoked with adaptation, run by run (nominal-sensor model):**

| Scenario | All ten runs together | Lowest run | Median run | Highest run |
|---|---|---|---|---|
| Sudden, moderate | 80 % | 73 % | 79 % | 88 % |
| Gradual, moderate | 88 % | 84 % | 87 % | 92 % |

During the gradual ramp itself, adaptation reduces honest revocations of this model from 473 to 224 of 2,049.

### Setup paragraph (Section IX)

Change "We stream simulator traffic … 90 min per run" to say that every scenario is repeated on ten independent traffic runs. Replace the poisoning sentence with:

```latex
In \emph{poisoning} runs, which instantiate capability A4, 10, 20 or 30\,\% of
the vehicles are \emph{near-threshold attackers}. They know the model, the road
map, the live threshold and all neighbours' messages. For each message they try
34 variants, with small lies about position, speed, heading and acceleration, on a
copy of the IDS, and send the one with the highest score that stays 1 logit below the
threshold and violates no physics check, now or if it is repeated in the next
message. A further 10\,\% of the vehicles run ordinary attacks, about half of
them chosen from the attacks that only the ML layer detects; the question is
whether these escape because of the poisoning.
```

### "Sensor drift" subsection (line 1063)

Replace its text with:

```latex
Table~\ref{tab:adapt} shows the results. The deployed model, which was trained
with 1--4$\times$ sensor noise, tolerates even the severe degradation: 5 of
4{,}259 honest vehicles are revoked after a sudden change, with and without
adaptation. For this model adaptation brings no measurable benefit. It is a
safeguard for models whose training did not cover the sensor quality met on the
road. For the nominal-sensor model it reduces honest revocations by 80\,\%
after a sudden change (2{,}740 to 555; 73--88\,\% per run) and by 88\,\% after
a gradual one (1{,}354 to 169). The fallback engaged in every run of that model,
40--176\,s after a sudden change. The protection is incomplete, and it costs
detection: 277 instead of 293 of 299 attackers are revoked.

The drift status alone is not a reliable alarm. Before any change, it was
\emph{stable} in only 9\,\% of the updates, \emph{warning} in 68\,\% and
\emph{drift} in 23\,\%, because the live sample covers only some 30--100
vehicles. After a sudden change it became \emph{drift} within 10--176\,s. The
threshold does not use this status, and the fallback also requires 30\,\% of the
vehicles to be flagged, which never happened in these runs before the change.
```

Then keep the sentence about the lower bound from A5. Use the new timeline figure `ids/experiments/results/adaptation/adaptation_timeline.png`; in its caption, add "one of the ten runs" and change "drift detected" to "drift status".

**Delete everywhere:** "Drift is detected 11.7 s after the sensors degrade." That was simply the time of the next 30-second check.

### "Poisoning" subsection (line 1081)

Replace its text with this.

| Attackers near the threshold | Threshold reaches 0.959 | Ordinary attackers revoked, static → adaptive (of 522) | Honest revoked |
|---|---|---|---|
| 10 % of vehicles | 10 of 10 runs, after 16–52 min | 507 → 504 | 0 of 3,574 |
| 20 % of vehicles | 10 of 10 runs, after 7–16 min | 507 → 497 | 0 of 3,121 |
| 30 % of vehicles | 10 of 10 runs, after 7–13 min | 507 → 497 | 0 of 2,686 |
| Worst case: threshold held at 0.959 | always | 507 → 497 | 0 of 4,030 |
| Worst case, and ML evidence kept weak | always | 507 → 491 | 0 of 4,030 |

```latex
Near-threshold attackers can steer the threshold. They push it from 0.758 to
its upper bound of 0.959 in every run: within 7--16\,min if they are 20 or
30\,\% of the vehicles, and within 16--52\,min if they are 10\,\%. The bound
limits the damage: of 522 ordinary attackers, 497--504 are revoked instead of
507, and no honest vehicle is revoked. Holding the threshold at its bound for the
whole run, which is the most that any manipulation of the threshold can achieve,
gives the same 497; keeping ML evidence at weak weight as well gives 491.

The near-threshold attackers themselves are hard to catch with either IDS. With
30\,\% of them, 63 of 1{,}344 are revoked with the static and 15 with the
adaptive threshold. Their lies are small, with a median of about 2\,m in
position, 0.6\,m/s in speed and 4--5$^\circ$ in heading. With attackers that the
ML layer does detect, up to 20\,\% of the vehicles did not raise the threshold
in a single run each.
```

### Discussion and design text

**"Robustness to poisoning" (line 557).** The rules described there are correct. Change its last sentence to "Sec.~\ref{sec:adapt_results} shows that such attackers do reach the bound, and what this costs."

**"Near-threshold poisoning" (line 1121).** **Superseded:** the new discussion section in A11 already covers it. Use the text below only for the two numbers that belong in Section IX: the bound of 0.959 and the cost of at most 10 of 507 revocations.

```latex
\textbf{Near-threshold poisoning.} An adversary that keeps its scores just below
$\tau$ can raise the threshold to its upper bound,
$\sigma(\operatorname{logit}0.758+2)\approx0.959$
(Sec.~\ref{sec:adapt_results}). In our simulation this cost at most 10 of 507
revocations, because most ordinary attacks are still caught at the bound. An attack designed
to score between the trained threshold and the bound would benefit more, and we
did not test one. The result holds for one simulated road and for the deployed
model. A tighter upper bound, or a benign sample restricted to vehicles
corroborated by several RSUs, would reduce the residual risk further.
```

**Conclusion.** Replaced as a whole in A11.

**Limits to state:** one simulated road with about 7 vehicles at a time, each sending at 1 Hz; the attackers' distance to the threshold (1 logit) was chosen on the first of the ten runs, because there it raised the threshold as fast as any other distance and was almost never noticed; poisoning was not combined with sensor drift.

---

## A15. Load test (review point 11)

The IDS service ran with the published PCA and MA on one laptop (Intel i7-6820HQ, 4 cores, Windows, plugged in). 50 to 400 honest simulated vehicles sent signed messages over the local network interface for 40 s. Every CAM carried an ECDSA signature and certificate, and every vehicle sent one real Dilithium2 DENM every 10 s. The first 10 s are not counted. The current detector (A16) was used. Sources: `load_test.json` and `false_alarms.json` in `ids/experiments/results/load/`; script `ids/experiments/load_test.py`.

### Speed

| Vehicles × rate | Messages/s sent | Handled within 100 ms | Median delay | 99th percentile | Messages lost |
|---|---|---|---|---|---|
| 50 × 1 Hz (3 runs) | 55 | 100 % | 3 ms | 33–34 ms | 0 |
| 50 × 10 Hz (3 runs) | 505 | 100 % | 1 ms | 16 ms | 0 |
| 100 × 1 Hz (3 runs) | 110 | 100 % | 2 ms | 33–43 ms | 0 |
| 100 × 10 Hz | 1,010 | 100 % | 1 ms | 20 ms | 0 |
| 200 × 1 Hz (3 runs) | 220 | 100 % | 2 ms | 38–44 ms | 0 |
| 200 × 5 Hz | 1,020 | 99.9 % | 3 ms | 59 ms | < 0.01 % |
| 200 × 10 Hz | 2,020 | 99.9 % | 9 ms | 69 ms | 0.1 % |
| 400 × 1 Hz | 440 | 42 % | 145 ms | 0.9 s | 0 |
| 400 × 2 Hz | 840 | 2 % | 326 ms | 0.6 s | 0 |
| 400 × 10 Hz | 4,040 | 0 % | 5.6 s | 6.5 s | 57 % |

- **Limit:** 200 vehicles at any legal rate; 400 vehicles overload the single worker.
- **DENMs are the expensive part.** The IDS spends 12–19 ms on a DENM and 0.3–2 ms on a CAM. Without DENMs, 400 vehicles at 1 Hz are all handled within 100 ms (1 run).
- **Do not quote the earlier load-test numbers or a speed-up factor.** DENMs were also about twice as slow in the earlier test although their code is unchanged, so the computer itself was probably slower then.
- In all 25 live runs together, at most one honest vehicle per run was alerted, and none was revoked.

### False alarms by message rate and traffic density

These runs replay honest vehicles for 120 s in simulated time, so speed plays no part. One run each.

| Vehicles | Rate | Neighbours within 300 m | Honest alerted (full system) | Honest revoked | Honest alerted (rules only) |
|---|---|---|---|---|---|
| 50 | 1 / 2 / 5 / 10 Hz | 11–12 | 1 / 1 / 2 / 0 | 0 | 0 |
| 100 | 1 Hz | 23 | 1 | 0 | 0 |
| 200 | 1 / 2 / 5 / 10 Hz | 48 | 0 / 0 / 0 / 0 | 0 | 0 |
| 400 | 1 Hz | 96 | 6 | 0 | 5 |

### Text for Section VIII

Add as a new subsection after the "Latency" paragraph:

```latex
\subsection{Load, message rate and traffic density}
\label{sec:load}
Table~\ref{tab:load} shows the service under load. We ran it with 50--400 honest
simulated vehicles on one laptop
(Intel i7-6820HQ). Each vehicle sent signed CAMs at 1--10\,Hz and one Dilithium2
DENM every 10\,s. Up to 200 vehicles, at least 99.8\,\% of the messages were
handled within 100\,ms at every rate, which is about 2{,}000 messages per second
at 10\,Hz. With 400 vehicles the single worker was overloaded: 42\,\% of the
messages were handled in time at 1\,Hz, and at 10\,Hz 57\,\% were lost. DENMs
take 12--19\,ms each, against 0.3--2\,ms for a CAM.

Message rate and density also affect detection. An earlier version of the
system, whose rate check and classifier assumed sparse 1\,Hz traffic, revoked
honest vehicles that sent faster or drove in dense traffic. We therefore
introduced the sampling of Sec.~\ref{sec:arch} and retrained the classifier on
dense, mixed-rate traffic. On new simulated traffic with about 10--310 vehicles
at a time and 1--10\,Hz, the corrected system revokes 6 of 2{,}570 honest
vehicles, against 1{,}431 before, and 284 of 291 attackers, as before.
```

Check that `sec:arch` is the label of the architecture section, or use the correct one.

**Limits to state:** one laptop, which also ran the sender and the SCMS services; one IDS process; honest traffic only in the load test; most settings were run once; all high-rate and dense traffic is simulated.

The conclusion in A11 already contains the load limit.

---

## A16. The detector now handles 10 Hz and dense traffic (follow-up to review point 11)

The load test showed that the old system revoked honest vehicles above 2 messages per second and in dense traffic. Both problems were fixed on 25 Dec 2026. **The VeReMi results do not change**: its vehicles send at 1 Hz and that setting still analyses every message. The full pipeline was replayed on both official test partitions and gave identical results.

### What changed

1. **Which messages are analysed.** Every message still gets the signature, revocation, timing, replay and value checks, and a quick comparison with the vehicle's last analysed message. The physics checks and the classifier run on about one message per vehicle and second, chosen at a random moment, and on every message that looks suspicious.
2. **The rate check.** In the live system, `beacon_rate` now flags senders above the legal 10 Hz instead of every interval below 0.5 s.
3. **The classifier of the live system** was retrained on simulated traffic with about 10 to 310 vehicles at a time, 1, 2, 5 and 10 Hz, and 1–4× sensor noise. Its threshold is 0.758 (before: 0.929).

### Before and after, on the same new traffic

Ten traffic runs (five densities, nominal and 1–4× sensor noise), all four rates mixed, 13 attack types. Neither model was trained on this traffic. Source: `ids/experiments/results/live_model_comparison.json`.

| Vehicles on the road | Honest revoked, before | Honest revoked, now | Attackers revoked, before | Attackers revoked, now |
|---|---|---|---|---|
| about 10 | 101 of 191 | **0** | 20 of 20 | 20 |
| about 30 | 57 of 112 | **0** | 10 of 10 | 10 |
| about 100 | 182 of 333 | **0** | 30 of 30 | 30 |
| about 200 | 389 of 727 | **3** | 70 of 71 | 70 |
| about 310 | 702 of 1,207 | **3** | 154 of 160 | 154 |
| **All** | **1,431 of 2,570** | **6** | **284 of 291** | **284** |

Honest vehicles alerted: 1,772 before, 33 now.

The classifier alone, on other unseen traffic (`live_model.json`): 11 of 1,853 honest vehicles flagged (0.6 %) and 800 of 824 attacker identities detected (97.1 %). All 24 missed ones are Sybil identities (176 of 200 detected).

### Text for the paper

In the table of plausibility checks (Table I, line 413), keep "beacon interval < 0.5 s" for the VeReMi evaluation and add to the caption or note: "at 1 Hz; in the prototype, more than the legal 10 Hz".

Add to the architecture section:

```latex
\textbf{Message rate.} CAMs may be sent at 1--10\,Hz, whereas the motion features
compare messages about one second apart. Every message passes the certificate,
timing, replay and range checks and is compared with the sender's last analysed
message. The physics checks and the classifier then process about one message
per vehicle and second, chosen at a random time 0.5--0.8\,s after the previous
one, and every message that the first checks find suspicious. Because the choice is
random, a sender cannot know which messages are only checked quickly. At
1\,Hz, the rate of VeReMi NextGen, every message is analysed.
```

Add to Section VIII, where the deployed model is described:

```latex
The deployed classifier is trained on simulated traffic with about 10--310
vehicles at a time, message rates of 1, 2, 5 and 10\,Hz and 1--4$\times$ sensor
noise. Its threshold (0.758) allows at most 1\,\% of honest vehicles to be
flagged at each density, on out-of-fold scores.
```

### Limits to state

- **A flood below 10 Hz is legal and is no longer an attack for the live system.** The DoS vehicles of VeReMi send at about 6 Hz. They count as attackers in the VeReMi results, which use the 1 Hz setting. The simulator's DoS attack sends faster than allowed and is still detected and revoked.
- An attacker that puts small lies only into some of its messages at a high rate was not evaluated. Large lies (60 m in one message out of five at 10 Hz) do leave physics evidence.
- Dense and high-rate traffic was tested only on our simulated road, the same simulator that produced the training data.

---

## A17. Order of the tables (second review, point 2)

IEEE numbers tables in the order in which they are first cited, and LaTeX numbers them in the order of the source. Place each table directly after the paragraph that cites it first, in this order:

| No. | Label | Content | Section | First cited in | Source |
|---|---|---|---|---|---|
| 1 | `tab:related` | Related work | II | "Research gap" | A9 |
| 2 | `tab:features` | Message features | IV | Features subsection | A5 |
| 3 | `tab:l1` | Plausibility checks | IV | L1 subsection | paper |
| 4 | `tab:versions` | Model versions | VI | after the description of the data | A6 |
| 5 | `tab:pitfalls` | Effect of dataset pitfalls | VI | after the list of pitfalls | A13 |
| 6 | `tab:official` | Classifier, official partitions | VII | first paragraph | A12 |
| 7 | `tab:pipeline` | Pipeline, official partitions | VII | second paragraph | A12 |
| 8 | `tab:officialattack` | Results per attack | VII | second paragraph | A12 |
| 9 | `tab:fusion` | Fusion ablation | VII | "Ablation: evidence fusion" | A13 |
| 10 | `tab:catch` | CaTch baseline, message and vehicle level | VII | "Published baseline" | A13 |
| 11 | `tab:xgb` | Our own five splits, classifier | VII | supporting check | A8 |
| 12 | `tab:perattack` | Our own split, pipeline | VII | supporting check | A8 |
| 13 | `tab:labels` | Corrected labels | VII | after `tab:perattack` | A7 |
| 14 | `tab:map` | Effect of the road map | VII | road-map ablation | A8 |
| 15 | `tab:rules` | Revocation rules | VII | "Choice of the revocation rule" | A8 |
| 16 | `tab:models` | Model families | VII | model comparison | A8 |
| 17 | `tab:sim` | Transfer to the simulator | VIII | transfer | A10 |
| 18 | `tab:e2e` | Live attacks | VIII | end-to-end results | A10 |
| 19 | `tab:load` | Load test | VIII | load subsection | A15 |
| 20 | `tab:overhead` | Communication overhead | VIII | overhead subsection | A5 |
| 21 | `tab:adapt` | Adaptation | IX | "Sensor drift" | A14 |

- **"Table II" to "Table VII" in this file mean the old numbers** of the 22 Dec version. In the paper, always use `\ref`, never a typed number.
- In the text for the published baseline (A13), add after its first sentence: "Table~\ref{tab:catch} gives the results."
- In the Discussion, the reference to `tab:fusion` is a repeated citation, so it does not affect the order.
- **If 21 tables are too many for the page limit**, move `tab:officialattack`, `tab:labels`, `tab:map` and the per-attack F1 values of CaTch to supplementary material. Then remove their `\ref` from the text.
- To check: compile, then read the text once and confirm that the table numbers appear in the order 1, 2, 3. We could not compile the paper here, because no LaTeX is installed.

---

# Part B. Experiments the developers still have to run

All experiments of both reviews are done. Not implemented or evaluated: dense VeReMi traffic and several cooperating road-side units.

| # | Experiment | Review points | Parts of the paper that will change |
|---|---|---|---|
| B1 | **Done.** Road maps from separate traffic, Tables II–V rerun (A6, A8, A10) | 1 | Tables II, III, IV and V |
| B2 | **Done, see A12**, for the predefined partitions, urban traffic and `constantSpeedOffset`. High density is not evaluated | 6 | Section VI, new results tables |
| B3 | **Done.** Ablations: no road map and revocation rules (A8), no fusion and the effect of each dataset pitfall (A13) | 7, 9 | Section VII, contributions 2 and 3 |
| B4 | **Done, see A13.** A published detector (CaTch) on the official partitions | 9 | Section VII, new table |
| B5 | **Done, see A8.** If the authors adopt a different rule, Tables III, V, VI and VII must be rerun | 7 | Section VII, new table |
| B6 | **Done, see A10.** Position mirroring and sudden constant speed added; all attacks rerun with and without ML on one simulator, ten honest vehicles, six runs each | 12 | Table VI, Section VIII |
| B7 | **Done, see A14.** Near-threshold poisoning, gradual drift, ten repeated runs | 10 | Section IX, Table VII |
| B8 | **Done.** The 20 s delay of the replay attack was a measurement error; corrected values in A10 | 3 | Table VI |
| B9 | **Not needed.** The new title does not mention post-quantum cryptography, so binding the Dilithium keys stays future work | 5 | – |
| B10 | **Done, see A15 and A16.** Load test with hundreds of vehicles and rates up to 10 Hz; false alarms at high rates and densities fixed | 11 | Sections IV and VIII |
| B11 | **Done, see A12 and A13.** Road map from separate traffic (7 AM) and urban thresholds on the official partitions | second review, 8 | Section VII |
| B12 | **Done, see A5.** Size of messages, reports and the revocation list | second review, 6 | Section VIII |

**Earlier no-road-map result.** An internal report gives 72 % to 79 % detection without a road map. It came from an older feature version, so do not cite it. Use the new result in A8.

---

# Part C. Information from the authors

**Settled:**

- **Authors (C1).** The seven authors and emails in A1; Samir A. ElSagheer is not an author. The six student addresses match those printed in Paper 1.
- **Funding (C3).** None.
- **Paper 1 citation (C2).** Published at IEEE ASSIC 2026; the entry is in A9.
- **Code and data (C4).** The code is linked, under the MIT licence.

**Replace the Acknowledgment section (lines 1190–1192)** with the text below. This removes the last visible TODO in the paper; the command `\todo` (line 33) can then be deleted.

```latex
\section*{Data and Code Availability}
The code, trained models and result files are available at
\url{https://github.com/Mostafa-Mohamed-Atef/AI-Driven-Adaptive-Post-Quantum-Security-Framework-for-V2X-Systems}
under the MIT licence. VeReMi NextGen is available at
\url{https://doi.org/10.5281/zenodo.19665762} (CC BY 4.0).

\section*{Acknowledgment}
The authors thank the creators of the VeReMi, VeReMi Extension and VeReMi
NextGen datasets. This research received no external funding.
```

Add `\usepackage{url}` to the preamble. All links were opened without signing in and work. If the venue reviews **double-blind**, leave out the author block, the code link and the acknowledgment until acceptance.

**The code link is ready:** the current code and the MIT licence were pushed on 25 Dec 2026 (commit `4b756e2`).

**Still open:**

1. **Author order.** All seven authors should approve the order in A1.
2. **Use of AI tools (C5).** IEEE asks authors to disclose AI-generated content, including text, figures and code, in the acknowledgment. Much of the code and analysis for this paper was written with an AI assistant. Suggested sentence, for the authors to adapt and approve:

   ```latex
   The authors used Claude (Anthropic) to write and test parts of the detection
   software and experiment scripts and to draft parts of the text. The authors
   reviewed the results and take full responsibility for the content.
   ```

3. **Title.** Confirm the title proposed in the second review (A1).
4. **New references.** An author must open the 13 papers added in A9 and confirm the table.

---

# Part D. Where each review point is handled

## First review

| Review point | Edit now | Needs experiments or authors |
|---|---|---|
| 1. Road-map leakage | A6, A8, A10 (new results) | – |
| 2. The 91.3 % detection rate | A2, A8 | – |
| 3. Revocation and attack coverage | A2, A10, A11 | – |
| 4. Contradictions | A5, A8 | – |
| 5. Post-quantum framing | A1, A4 | – |
| 6. Evaluation data | A2, A6, A11, A8 (intervals), A12 (official partitions, urban) | High density not evaluated |
| 7. Revocation policy | A5, A8 (rule comparison) | – |
| 8. Method clarity | A5 | – |
| 9. Missing experiments | A7 (corrected labels), A8 (road map, revocation rules), A9, A13 (fusion, pitfalls, CaTch) | – |
| 10. Stronger attacker | A3, A5, A11, A14 | – |
| 11. Scalability | A6, A15, A16 | – |
| 12. Comparable prototype | A10 | – |
| 13. Unfinished content | A1, A9, Part C | Author order, AI-use statement (C5) |
| 14. References and related work | A9 (all references checked) | – |
| 15. Abstract and conclusion | A2, A11 | – |

## Second review

| Review point | Where | Still open |
|---|---|---|
| 1. Title | A1 | Authors confirm |
| 2. Order of the tables | A17 | Check after compiling |
| 3. Abstract of 250 words, with pipeline false alarms and load limit | A2 | – |
| 4. Introduction on vehicular ad hoc networks, shorter contributions, adaptation as a limited safeguard | A3 | – |
| 5. Related work, research gap, summary table | A9 | An author must read the 13 added papers |
| 6. Overhead of messages, reports and revocation list; several road-side units | A5 | Several units are described, not tested |
| 7. Algorithm 1 matches the text | A5 | – |
| 8. Vehicles and traces, model versions, separate road map, urban thresholds | A6, A12, A13 | The pitfall study keeps the old map (A13) |
| 9. Discussion without repeated results | A11 | – |
| 10. Shorter conclusion | A11 | – |
